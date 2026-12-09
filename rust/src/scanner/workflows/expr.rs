//! The GitHub Actions expression language, as far as `vorda workflows` reads it: the `${{ }}`
//! fences in a value and a parse of the expression inside one.

/// Deepest nesting of brackets and calls parsed; a deeper expression is not parsed.
const MAX_NESTING: usize = 32;

/// The `${{ }}` expressions in a value: the byte offset of each `${{` and the text inside it.
pub(super) fn fences(text: &str) -> Vec<(usize, &str)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(found) = text[from..].find("${{") {
        let start = from + found;
        let mut i = start + 3;
        let mut quoted = false;
        while i < bytes.len() && (quoted || !(bytes[i] == b'}' && bytes.get(i + 1) == Some(&b'}')))
        {
            quoted ^= bytes[i] == b'\'';
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        out.push((start, &text[start + 3..i]));
        from = i + 2;
    }
    out
}

/// A parsed expression. Paths keep the case of names as written, with indexes as `.key` (a
/// string index) or `.*`; indexes and properties of anything but a path are dropped.
#[derive(Debug, PartialEq)]
pub(super) enum Expr {
    Path(String),
    Text(String),
    /// A number, `true`, `false` or `null`, lower-cased.
    Literal(String),
    Call(String, Vec<Expr>),
    Not(Box<Expr>),
    And(Vec<Expr>),
    Or(Vec<Expr>),
    /// A chain of comparisons: its operands and, between them, its operators.
    Compare(Vec<Expr>, Vec<&'static str>),
}

impl Expr {
    /// The operands of a chain of `&&`, through brackets: the terms that must all be true.
    pub(super) fn terms(&self) -> Vec<&Expr> {
        match self {
            Expr::And(operands) => operands.iter().flat_map(Expr::terms).collect(),
            other => vec![other],
        }
    }

    /// This expression and every expression inside it, outermost first; inside `!x` only when
    /// `into_not`.
    pub(super) fn walk(&self, into_not: bool) -> Vec<&Expr> {
        let mut out = vec![self];
        let mut i = 0;
        while i < out.len() {
            let e = out[i];
            let inner: &[Expr] = match e {
                Expr::Call(_, args) => args,
                Expr::And(v) | Expr::Or(v) | Expr::Compare(v, _) => v,
                Expr::Not(e) if into_not => std::slice::from_ref(e.as_ref()),
                _ => &[],
            };
            out.extend(inner);
            i += 1;
        }
        out
    }

    /// The path, lower-cased, when this is one.
    pub(super) fn path(&self) -> Option<String> {
        match self {
            Expr::Path(path) => Some(path.to_ascii_lowercase()),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq)]
enum Token {
    Name(String),
    /// A string literal (a property name when used as an index).
    Key(String),
    /// A number, `true`, `false` or `null`, lower-cased.
    Literal(String),
    Sym(&'static str),
}

const SYMBOLS: [&str; 16] = [
    "==", "!=", "<=", ">=", "&&", "||", "(", ")", "[", "]", ".", ",", "!", "<", ">", "*",
];

fn tokens(text: &str) -> Option<Vec<Token>> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(&c) = chars.get(i) {
        let word = |i: &mut usize, more: fn(char) -> bool| {
            let start = *i;
            while chars.get(*i).is_some_and(|&c| more(c)) {
                *i += 1;
            }
            chars[start..*i].iter().collect::<String>()
        };
        if c.is_whitespace() {
            i += 1;
        } else if c == '\'' {
            let mut key = String::new();
            i += 1;
            loop {
                match (chars.get(i), chars.get(i + 1)) {
                    (None, _) => return None,
                    (Some('\''), Some('\'')) => {
                        key.push('\'');
                        i += 2;
                    }
                    (Some('\''), _) => {
                        i += 1;
                        break;
                    }
                    (Some(&c), _) => {
                        key.push(c);
                        i += 1;
                    }
                }
            }
            out.push(Token::Key(key));
        } else if c.is_ascii_alphabetic() || c == '_' {
            let name = word(&mut i, |c| {
                c.is_ascii_alphanumeric() || c == '_' || c == '-'
            });
            out.push(match name.to_ascii_lowercase().as_str() {
                literal @ ("true" | "false" | "null") => Token::Literal(literal.into()),
                _ => Token::Name(name),
            });
        } else if c.is_ascii_digit()
            || (c == '-' && chars.get(i + 1).is_some_and(char::is_ascii_digit))
        {
            let start = i;
            i += 1;
            word(&mut i, |c| c.is_ascii_alphanumeric() || c == '.');
            let number: String = chars[start..i].iter().collect();
            out.push(Token::Literal(number.to_ascii_lowercase()));
        } else {
            let rest: String = chars[i..chars.len().min(i + 2)].iter().collect();
            let sym = SYMBOLS.iter().find(|s| rest.starts_with(**s))?;
            i += sym.chars().count();
            out.push(Token::Sym(sym));
        }
    }
    Some(out)
}

struct Parser {
    tokens: Vec<Token>,
    at: usize,
    depth: usize,
}

impl Parser {
    fn eat(&mut self, sym: &str) -> bool {
        let found = matches!(self.tokens.get(self.at), Some(Token::Sym(s)) if *s == sym);
        self.at += usize::from(found);
        found
    }

    /// `&&` binds tighter than `||`, as in GitHub's expressions.
    fn or(&mut self) -> Option<Expr> {
        self.depth += 1;
        if self.depth > MAX_NESTING {
            return None;
        }
        let mut operands = vec![self.and()?];
        while self.eat("||") {
            operands.push(self.and()?);
        }
        self.depth -= 1;
        Some(if operands.len() == 1 {
            operands.remove(0)
        } else {
            Expr::Or(operands)
        })
    }

    fn and(&mut self) -> Option<Expr> {
        let mut operands = vec![self.compare()?];
        while self.eat("&&") {
            operands.push(self.compare()?);
        }
        Some(if operands.len() == 1 {
            operands.remove(0)
        } else {
            Expr::And(operands)
        })
    }

    fn compare(&mut self) -> Option<Expr> {
        let mut operands = vec![self.unary()?];
        let mut ops = Vec::new();
        while let Some(op) = ["==", "!=", "<=", ">=", "<", ">"]
            .into_iter()
            .find(|op| self.eat(op))
        {
            ops.push(op);
            operands.push(self.unary()?);
        }
        Some(if ops.is_empty() {
            operands.remove(0)
        } else {
            Expr::Compare(operands, ops)
        })
    }

    /// Leading `!`s are read in a loop, so a long run of them cannot overflow the stack; an even
    /// run keeps two, since `!!x` is a boolean, not `x`.
    fn unary(&mut self) -> Option<Expr> {
        let mut nots = 0;
        while self.eat("!") {
            nots += 1;
        }
        let mut value = self.primary()?;
        loop {
            if self.eat(".") {
                let part = match self.tokens.get(self.at)? {
                    Token::Name(name) => name.clone(),
                    Token::Sym("*") => "*".into(),
                    _ => return None,
                };
                self.at += 1;
                if let Expr::Path(path) = &mut value {
                    path.push('.');
                    path.push_str(&part);
                }
            } else if self.eat("[") {
                let part = match (self.tokens.get(self.at), self.tokens.get(self.at + 1)) {
                    (Some(Token::Key(key)), Some(Token::Sym("]"))) => key.clone(),
                    _ => "*".into(),
                };
                self.or()?;
                if !self.eat("]") {
                    return None;
                }
                if let Expr::Path(path) = &mut value {
                    path.push('.');
                    path.push_str(&part);
                }
            } else {
                break;
            }
        }
        if nots > 0 {
            value = Expr::Not(Box::new(value));
        }
        if nots > 1 && nots % 2 == 0 {
            value = Expr::Not(Box::new(value));
        }
        Some(value)
    }

    fn primary(&mut self) -> Option<Expr> {
        let token = self.tokens.get(self.at)?.clone();
        self.at += 1;
        match token {
            Token::Sym("(") => {
                let value = self.or()?;
                self.eat(")").then_some(value)
            }
            Token::Name(name) if self.eat("(") => {
                let mut args = Vec::new();
                if !self.eat(")") {
                    loop {
                        args.push(self.or()?);
                        if self.eat(")") {
                            break;
                        }
                        if !self.eat(",") {
                            return None;
                        }
                    }
                }
                Some(Expr::Call(name, args))
            }
            Token::Name(name) => Some(Expr::Path(name)),
            Token::Key(text) => Some(Expr::Text(text)),
            Token::Literal(literal) => Some(Expr::Literal(literal)),
            Token::Sym(_) => None,
        }
    }
}

/// The expression in `text` (no fence), or `None` when it cannot be parsed or nests too deeply.
pub(super) fn parse(text: &str) -> Option<Expr> {
    let mut parser = Parser {
        tokens: tokens(text)?,
        at: 0,
        depth: 0,
    };
    let value = parser.or()?;
    (parser.at == parser.tokens.len()).then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fences_end_at_the_first_closing_braces_outside_a_string() {
        let found = fences("a ${{ x }} b ${{ format('}}', y) }} ${{ open");
        let inner: Vec<&str> = found.iter().map(|(_, e)| *e).collect();
        assert_eq!(inner, [" x ", " format('}}', y) "]);
        assert_eq!(found[0].0, 2);
    }

    #[test]
    fn and_binds_tighter_than_or() {
        let path = |p: &str| Expr::Path(p.into());
        assert_eq!(
            parse("a || b && ''"),
            Some(Expr::Or(vec![
                path("a"),
                Expr::And(vec![path("b"), Expr::Text(String::new())])
            ]))
        );
        assert_eq!(
            parse("(a && b) && !!c").unwrap().terms(),
            [
                &path("a"),
                &path("b"),
                &Expr::Not(Box::new(Expr::Not(Box::new(path("c")))))
            ]
        );
    }
}
