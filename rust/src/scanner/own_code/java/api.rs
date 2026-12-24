use tree_sitter::Node;

use super::{
    children, field, Analyzer, Collection, Constant, CookieState, Kind, Made, Rule, State, Taint,
    Value,
};

pub(super) const TYPES: &[(&str, Kind)] = &[
    ("javax.servlet.ServletRequest", Kind::Request),
    ("jakarta.servlet.ServletRequest", Kind::Request),
    ("javax.servlet.http.HttpServletRequest", Kind::Request),
    ("jakarta.servlet.http.HttpServletRequest", Kind::Request),
    (
        "javax.servlet.http.HttpServletRequestWrapper",
        Kind::Request,
    ),
    (
        "jakarta.servlet.http.HttpServletRequestWrapper",
        Kind::Request,
    ),
    ("javax.servlet.ServletContext", Kind::ServletContext),
    ("jakarta.servlet.ServletContext", Kind::ServletContext),
    ("javax.servlet.http.HttpServletResponse", Kind::Response),
    ("jakarta.servlet.http.HttpServletResponse", Kind::Response),
    ("javax.servlet.http.Cookie", Kind::Cookie),
    ("jakarta.servlet.http.Cookie", Kind::Cookie),
    ("javax.crypto.Cipher", Kind::Cipher),
    ("java.security.MessageDigest", Kind::Digest),
    ("java.util.Random", Kind::WeakRandom),
    ("java.util.SplittableRandom", Kind::WeakRandom),
    ("java.util.concurrent.ThreadLocalRandom", Kind::WeakRandom),
    ("java.security.SecureRandom", Kind::SecureRandom),
    ("java.lang.Math", Kind::Math),
    ("java.lang.StrictMath", Kind::Math),
    ("java.lang.Runtime", Kind::Runtime),
    ("java.lang.ProcessBuilder", Kind::ProcessBuilder),
    ("java.sql.Connection", Kind::Connection),
    ("java.sql.Statement", Kind::Statement),
    ("java.sql.PreparedStatement", Kind::PreparedStatement),
    ("java.sql.CallableStatement", Kind::PreparedStatement),
    ("java.sql.DriverManager", Kind::DriverManager),
    ("javax.sql.DataSource", Kind::DataSource),
    (
        "org.springframework.jdbc.core.JdbcTemplate",
        Kind::JdbcTemplate,
    ),
    (
        "org.springframework.jdbc.core.JdbcOperations",
        Kind::JdbcTemplate,
    ),
    ("javax.naming.directory.DirContext", Kind::DirContext),
    ("javax.naming.directory.InitialDirContext", Kind::DirContext),
    ("javax.naming.ldap.LdapContext", Kind::DirContext),
    ("javax.naming.ldap.InitialLdapContext", Kind::DirContext),
    (
        "org.springframework.ldap.core.LdapTemplate",
        Kind::LdapTemplate,
    ),
    (
        "org.springframework.ldap.core.LdapOperations",
        Kind::LdapTemplate,
    ),
    ("javax.xml.xpath.XPathFactory", Kind::XPathFactory),
    ("javax.xml.xpath.XPath", Kind::XPath),
    ("java.nio.file.Files", Kind::Files),
    ("java.nio.file.Path", Kind::Path),
    ("java.nio.file.Paths", Kind::Paths),
    ("java.io.File", Kind::File),
    ("java.io.FileReader", Kind::FileReader),
    ("java.io.FileWriter", Kind::FileWriter),
    ("java.io.FileInputStream", Kind::FileInputStream),
    ("java.io.FileOutputStream", Kind::FileOutputStream),
    ("java.io.RandomAccessFile", Kind::RandomAccessFile),
    ("java.lang.Integer", Kind::Integer),
    ("java.lang.Long", Kind::Long),
    ("java.lang.Float", Kind::Number),
    ("java.lang.Double", Kind::Number),
    ("java.lang.String", Kind::String),
    ("java.lang.StringBuilder", Kind::StringBuilder),
    ("java.lang.StringBuffer", Kind::StringBuilder),
    ("java.util.Arrays", Kind::Arrays),
    ("java.util.List", Kind::List),
    ("java.util.Map", Kind::Map),
    ("java.util.ArrayList", Kind::List),
    ("java.util.LinkedList", Kind::List),
    ("java.util.Vector", Kind::List),
    ("java.util.HashMap", Kind::Map),
    ("java.util.LinkedHashMap", Kind::Map),
    ("java.util.TreeMap", Kind::Map),
    ("java.util.Hashtable", Kind::Map),
    ("java.net.URLDecoder", Kind::UrlDecoder),
    ("org.apache.commons.codec.binary.Base64", Kind::Base64Codec),
    ("java.util.Base64", Kind::Base64),
    ("org.owasp.esapi.ESAPI", Kind::Esapi),
    ("org.owasp.esapi.Encoder", Kind::Encoder),
    ("org.springframework.web.util.HtmlUtils", Kind::HtmlEscaper),
    (
        "org.apache.commons.lang.StringEscapeUtils",
        Kind::HtmlEscaper,
    ),
    (
        "org.apache.commons.lang3.StringEscapeUtils",
        Kind::HtmlEscaper,
    ),
    (
        "org.apache.commons.text.StringEscapeUtils",
        Kind::HtmlEscaper,
    ),
    ("java.util.Enumeration", Kind::Enumeration),
    ("java.io.BufferedReader", Kind::Reader),
];

pub(super) fn qualified_kind(name: &str) -> Kind {
    TYPES
        .iter()
        .find_map(|&(full, kind)| (full == name).then_some(kind))
        .unwrap_or_default()
}

fn weak_cipher(name: &str) -> bool {
    let mut parts = name.split('/');
    let algorithm = parts.next().unwrap_or_default().to_ascii_uppercase();
    let mode = parts.next().unwrap_or_default();
    matches!(
        algorithm.as_str(),
        "DES" | "DESEDE" | "TRIPLEDES" | "RC2" | "RC4" | "ARCFOUR" | "BLOWFISH"
    ) || algorithm.starts_with("PBEWITHMD5AND")
        || (mode.eq_ignore_ascii_case("ECB")
            && matches!(
                algorithm.as_str(),
                "AES" | "ARIA" | "CAMELLIA" | "CAST5" | "IDEA" | "SEED" | "SM4"
            ))
}

fn weak_digest(name: &str) -> bool {
    matches!(
        name.to_ascii_uppercase().as_str(),
        "MD2" | "MD4" | "MD5" | "SHA" | "SHA1" | "SHA-1"
    )
}

fn command_is_tainted(values: &[Value<'_>]) -> bool {
    let Some(first) = values.first() else {
        return false;
    };
    if let Some(command) = first.command {
        return command;
    }
    if first.taint.any() {
        return true;
    }
    let Constant::Text(executable) = first.constant else {
        return false;
    };
    let executable = executable.rsplit(['/', '\\']).next().unwrap_or("");
    let shell = match executable.to_ascii_lowercase().as_str() {
        "sh" | "bash" | "dash" | "ksh" | "zsh" => "-c",
        "cmd" | "cmd.exe" => "/c",
        "pwsh" | "pwsh.exe" | "powershell" | "powershell.exe" => "-command",
        _ => return false,
    };
    values.get(1..3).is_some_and(|args| {
        args[1].taint.any()
            && matches!(args[0].constant, Constant::Text(arg) if arg.eq_ignore_ascii_case(shell))
    })
}

pub(super) fn sequence<'src>(values: &[Value<'src>]) -> Value<'src> {
    Value {
        taint: values
            .iter()
            .fold(Taint::default(), |taint, value| taint | value.taint),
        elements: (values.len() <= 64).then(|| {
            values
                .iter()
                .enumerate()
                .filter(|(_, value)| value.taint.any())
                .fold(0, |mask, (at, _)| mask | 1 << at)
        }),
        predictable: values.iter().any(|value| value.predictable),
        command: Some(command_is_tainted(values)),
        ..Value::default()
    }
}

impl<'src> State<'src> {
    /// Whether a process command given as these arguments runs request input: a local list
    /// argument is checked in each alternative it may hold; untracked contents are not trusted
    /// to be a shell, so they do not count.
    fn command(&self, values: &[Value<'src>]) -> bool {
        if let [list] = values {
            match list.object.and_then(|id| self.collections.get(&id)) {
                Some(Collection::List(variants)) => {
                    return variants.iter().any(|items| command_is_tainted(items));
                }
                Some(_) => return false,
                None => {}
            }
        }
        command_is_tainted(values)
    }
}

/// Whether the argument is the literal `""` or `null`. A local's constant does not count: it
/// can be stale inside a loop.
fn empty_text(node: Option<Node<'_>>) -> bool {
    node.is_some_and(|node| {
        node.kind() == "null_literal"
            || (node.kind() == "string_literal" && node.byte_range().len() == 2)
    })
}

fn argument(node: Node<'_>, at: usize) -> Option<Node<'_>> {
    field(node, "arguments")
        .into_iter()
        .flat_map(children)
        .filter(|child| child.is_named() && !child.is_extra())
        .nth(at)
}

impl<'src, 'tree: 'src> Analyzer<'src, 'tree> {
    fn arguments(&mut self, node: Node<'_>, state: &mut State<'src>) -> Vec<Value<'src>> {
        field(node, "arguments")
            .into_iter()
            .flat_map(children)
            .filter(|child| !child.is_extra())
            .map(|child| self.expr(child, state))
            .collect()
    }

    pub(super) fn construct(&mut self, node: Node<'_>, state: &mut State<'src>) -> Value<'src> {
        use Kind::*;

        let ty = field(node, "type");
        let kind = ty
            .map(|ty| self.imports.kind(self.type_name(ty)))
            .unwrap_or_default();
        let values = self.arguments(node, state);
        if let Some(body) = children(node).find(|child| child.kind() == "class_body") {
            self.escape(body, state);
        }
        if let Some(class) = ty.and_then(|ty| self.local_class(ty)) {
            for value in values {
                state.forget(value);
            }
            return Value {
                class: Some(class),
                ..Value::default()
            };
        }
        let first = values.first().copied().unwrap_or_default();
        let second = values.get(1).copied().unwrap_or_default();
        match kind {
            Cookie => {
                let id = node.start_byte();
                state.cookies.insert(
                    id,
                    CookieState {
                        secure: Some(false),
                        predictable: second.predictable,
                        empty: empty_text(argument(node, 1)),
                        expired: false,
                        escaped: false,
                    },
                );
                Value {
                    object: Some(id),
                    ..Value::typed(kind)
                }
            }
            File => Value {
                taint: first.taint | second.taint,
                ..Value::typed(kind)
            },
            FileReader | FileWriter | FileInputStream | FileOutputStream | RandomAccessFile => {
                if first.taint.slash() {
                    self.hit(Rule::Traversal, node);
                }
                Value::typed(kind)
            }
            ProcessBuilder | StringBuilder => {
                let id = node.start_byte();
                let contents = if kind == ProcessBuilder {
                    Value {
                        command: Some(state.command(&values)),
                        ..Value::default()
                    }
                } else {
                    Value {
                        taint: first.taint,
                        predictable: first.predictable,
                        ..Value::default()
                    }
                };
                state.builders.insert(id, contents);
                Value {
                    object: Some(id),
                    ..Value::typed(kind)
                }
            }
            String => Value {
                taint: first.taint,
                predictable: first.predictable,
                ..Value::typed(kind)
            },
            List | Map if field(node, "body").is_none() => {
                let id = node.start_byte();
                let collection = match (kind, values.is_empty()) {
                    (List, true) => Collection::List(vec![Vec::new()]),
                    (_, true) => Collection::Map(Vec::new()),
                    _ => Collection::Mixed(Value::default()).mixed(super::fold(
                        values.iter().map(|value| state.content(*value)),
                    )),
                };
                state.collections.insert(id, collection);
                Value {
                    object: Some(id),
                    ..Value::typed(kind)
                }
            }
            _ => {
                let arguments = values.iter().map(|value| state.content(*value)).collect();
                let plain = kind == Unknown && children(node).all(|c| c.kind() != "class_body");
                let exact = Made(plain.then(|| self.made(node, arguments)).flatten());
                for value in values {
                    state.forget(value);
                }
                Value {
                    exact,
                    foreign: kind == Unknown && self.exact.following(),
                    ..Value::typed(kind)
                }
            }
        }
    }

    pub(super) fn call(&mut self, node: Node<'_>, state: &mut State<'src>) -> Value<'src> {
        use Kind::*;

        let name = field(node, "name")
            .map(|name| self.text(name))
            .unwrap_or("");
        let object = field(node, "object");
        let mut receiver = self.value(object, state);
        // Followed only when its class is certain, never by the type it is declared with.
        if receiver.foreign || (self.exact.unit != 0 && receiver.class.is_some()) {
            receiver.kind = Unknown;
        }
        let values = self.arguments(node, state);
        let first = values.first().copied().unwrap_or_default();
        let instance = !receiver.static_type;
        let classes: Vec<&'src str> = match object {
            None => self.classes.iter().rev().copied().collect(),
            Some(_) => receiver.class.into_iter().collect(),
        };
        for class in classes {
            // In a followed file only a certain target counts, even in the same class.
            if self.exact.unit == 0 && self.methods.contains_key(&(class, name, values.len())) {
                let returned = self.follow(class, name, &values, state);
                for value in &values {
                    state.forget(*value);
                }
                return returned.unwrap_or_default();
            }
        }
        if receiver.kind == Unknown {
            if let Some(returned) = self.follow_exact(node, name, receiver, &values, state) {
                for value in values.into_iter().chain([receiver]) {
                    state.forget(value);
                }
                return returned;
            }
        }
        // As for arrays, only an integer literal picks a list position (see `element_tainted`).
        let literal = field(node, "arguments")
            .and_then(|arguments| children(arguments).next())
            .is_some_and(|index| index.kind() == "decimal_integer_literal");
        if let Some(returned) = self.collection_call(receiver, name, &values, literal, state) {
            return returned;
        }
        let source = |kind| Value {
            kind,
            taint: Taint::SOURCE,
            ..Value::default()
        };
        let carry = |kind, value: Value<'src>| Value {
            kind,
            taint: value.taint,
            predictable: value.predictable,
            ..Value::default()
        };
        let following = self.exact.following();
        // The same path in another form, and a path freed of its `..` segments.
        let same = |kind| Value {
            normalized: receiver.normalized,
            ..carry(kind, receiver)
        };
        let clean = |kind| Value {
            normalized: following,
            ..carry(kind, receiver)
        };
        match (receiver.kind, name, instance) {
            (Cipher | Digest, "getInstance", false) => {
                if let Constant::Text(algorithm) = first.constant {
                    match receiver.kind {
                        Cipher if weak_cipher(algorithm) => self.hit(Rule::WeakCipher, node),
                        Digest if weak_digest(algorithm) => self.hit(Rule::WeakHash, node),
                        _ => {}
                    }
                }
                Value::typed(receiver.kind)
            }
            (WeakRandom, "current", false) => Value::typed(WeakRandom),
            (SecureRandom, "getInstance" | "getInstanceStrong", false) => {
                Value::typed(SecureRandom)
            }
            (
                WeakRandom,
                "nextInt" | "nextLong" | "nextDouble" | "nextFloat" | "nextBoolean"
                | "nextGaussian",
                true,
            )
            | (Math, "random", false) => Value {
                predictable: true,
                ..Value::default()
            },
            (Math, "abs" | "floor" | "ceil" | "round", false) => carry(Unknown, first),
            (Cookie, "setSecure" | "setValue" | "setMaxAge", true) => {
                if let Some(cookie) = receiver.object.and_then(|id| state.cookies.get_mut(&id)) {
                    match name {
                        "setSecure" => {
                            cookie.secure = match first.constant {
                                Constant::Bool(secure) => Some(secure),
                                _ => None,
                            };
                        }
                        "setValue" => {
                            cookie.predictable = first.predictable;
                            cookie.empty = empty_text(argument(node, 0));
                        }
                        _ => {
                            cookie.expired = argument(node, 0).is_some_and(|argument| {
                                argument.kind() == "decimal_integer_literal"
                                    && first.constant == Constant::Int(0)
                            });
                        }
                    }
                }
                Value::default()
            }
            (
                Cookie,
                "setHttpOnly" | "setPath" | "setDomain" | "setComment" | "setVersion",
                true,
            ) => Value::default(),
            (Response, "addCookie", true) => {
                if let Some(cookie) = first.object.and_then(|id| state.cookies.get(&id)) {
                    if cookie.secure == Some(false) && !cookie.deletes_itself() {
                        self.hit(Rule::CookieSecure, node);
                    }
                    if cookie.predictable {
                        self.hit(Rule::WeakRandom, node);
                    }
                }
                Value::default()
            }
            (
                Request,
                "getParameter" | "getHeader" | "getQueryString" | "getPathInfo" | "getRequestURI"
                | "getRequestURL" | "getServletPath",
                true,
            ) => source(String),
            (Request, "getParameterNames" | "getHeaderNames", true) => source(Enumeration),
            (Cookie, "getName", true) => carry(String, receiver),
            (UrlDecoder, "decode", false) => carry(String, first),
            (
                Base64Codec,
                "decodeBase64"
                | "encodeBase64"
                | "encodeBase64String"
                | "encodeBase64URLSafe"
                | "encodeBase64URLSafeString"
                | "encodeBase64Chunked",
                false,
            ) => carry(Unknown, first),
            (
                Base64,
                "getDecoder" | "getEncoder" | "getUrlDecoder" | "getUrlEncoder" | "getMimeDecoder"
                | "getMimeEncoder",
                false,
            ) => Value::typed(Base64Coder),
            (Base64Coder, "decode" | "encode" | "encodeToString", true) => carry(Unknown, first),
            (Esapi, "encoder", false) => Value::typed(Encoder),
            (
                Encoder,
                "encodeForHTML"
                | "encodeForHTMLAttribute"
                | "encodeForXML"
                | "encodeForXMLAttribute"
                | "encodeForJavaScript"
                | "encodeForURL"
                | "encodeForBase64",
                true,
            )
            | (
                HtmlEscaper,
                "htmlEscape" | "htmlEscapeDecimal" | "htmlEscapeHex" | "escapeHtml" | "escapeHtml3"
                | "escapeHtml4" | "escapeXml" | "escapeXml10" | "escapeXml11",
                false,
            ) => Value {
                taint: first.taint.escaped(),
                ..carry(String, first)
            },
            (Response, "getWriter", true) => Value::typed(Writer),
            (Writer, "print" | "println" | "write" | "format" | "printf" | "append", true) => {
                if values
                    .iter()
                    .any(|value| state.content(*value).taint.markup())
                {
                    self.hit(Rule::Xss, node);
                }
                receiver
            }
            (String, "charAt", true) => match (receiver.constant, first.constant) {
                (Constant::Text(text), Constant::Int(index)) if text.is_ascii() => {
                    usize::try_from(index)
                        .ok()
                        .and_then(|index| text.as_bytes().get(index))
                        .map_or_else(Value::default, |&byte| Value {
                            constant: Constant::Int(i64::from(byte)),
                            ..Value::default()
                        })
                }
                _ => Value::default(),
            },
            (
                String | Unknown,
                "replace" | "replaceAll" | "replaceFirst" | "intern" | "repeat" | "stripLeading"
                | "stripTrailing",
                true,
            ) => carry(
                String,
                super::fold([receiver].into_iter().chain(values.iter().skip(1).copied())),
            ),
            (String, "format" | "join" | "copyValueOf", false) => carry(
                String,
                super::fold(values.iter().map(|value| state.content(*value))),
            ),
            (StringBuilder, "insert" | "replace", true) => {
                let added = values.last().copied().unwrap_or_default();
                if let Some(builder) = receiver.object.and_then(|id| state.builders.get_mut(&id)) {
                    builder.taint |= added.taint;
                    builder.predictable |= added.predictable;
                }
                receiver
            }
            (StringBuilder, "reverse" | "delete" | "deleteCharAt" | "setCharAt", true) => receiver,
            (Request, "getParameterValues" | "getCookies" | "getInputStream", true) => {
                source(Unknown)
            }
            (Request, "getHeaders", true) => source(Enumeration),
            (Request, "getParameterMap", true) => source(Map),
            (Request, "getReader", true) => source(Reader),
            (Request, "getServletContext", true) => Value::typed(ServletContext),
            (Cookie, "getValue", true)
            | (Reader, "readLine", true)
            | (Enumeration, "nextElement", true)
            | (Map, "get", true) => carry(Unknown, receiver),
            // A list built from listed elements: a constant index picks that element.
            (List, "get", true) => Value {
                taint: receiver.element_tainted(
                    field(node, "arguments").and_then(|arguments| children(arguments).next()),
                    first.constant,
                ),
                predictable: receiver.predictable,
                ..Value::default()
            },
            (
                Integer | Long,
                "parseInt" | "parseLong" | "parseUnsignedInt" | "parseUnsignedLong" | "valueOf"
                | "decode",
                false,
            ) => Value {
                predictable: first.predictable,
                ..Value::default()
            },
            (Integer | Long | Number, "toString", false) | (String, "valueOf", false) => {
                carry(String, first)
            }
            (String, "concat", true) => Value {
                kind: String,
                taint: receiver.taint | first.taint,
                predictable: receiver.predictable || first.predictable,
                ..Value::default()
            },
            (StringBuilder, "append", true) => {
                if let Some(builder) = receiver.object.and_then(|id| state.builders.get_mut(&id)) {
                    builder.taint |= first.taint;
                    builder.predictable |= first.predictable;
                }
                receiver
            }
            (StringBuilder, "toString", true) => {
                let value = receiver.object.and_then(|id| state.builders.get(&id));
                carry(String, value.copied().unwrap_or_default())
            }
            (String | Unknown, "toString", true) => carry(String, receiver),
            (
                String | Unknown,
                "substring" | "strip" | "trim" | "toUpperCase" | "toLowerCase",
                true,
            ) => carry(String, receiver),
            (String | Unknown, "split" | "getBytes" | "toCharArray", true) => {
                carry(Unknown, receiver)
            }
            // One argument that may be an array (arrays have no kind): Java spreads it into the
            // list, so the list has the array's own positions (or, for an array of unknown
            // shape, any element). A string, list or other known type is one element.
            (List, "of", false) | (Arrays, "asList", false)
                if values.len() == 1
                    && first.kind == Unknown
                    && !matches!(first.constant, Constant::Text(_)) =>
            {
                Value {
                    kind: List,
                    taint: first.taint,
                    elements: first.elements,
                    predictable: first.predictable,
                    command: first.command,
                    ..Value::default()
                }
            }
            (List, "of", false) | (Arrays, "asList", false) => Value {
                kind: List,
                ..sequence(&values)
            },
            (DriverManager, "getConnection", false) | (DataSource, "getConnection", true) => {
                Value::typed(Connection)
            }
            (Connection, "createStatement", true) => Value::typed(Statement),
            (Connection, "prepareStatement" | "prepareCall", true) => {
                if first.taint.any() {
                    self.hit(Rule::Sql, node);
                }
                Value::typed(PreparedStatement)
            }
            (
                Statement | PreparedStatement,
                "execute" | "executeQuery" | "executeUpdate" | "executeLargeUpdate" | "addBatch",
                true,
            )
            | (
                JdbcTemplate,
                "execute" | "query" | "queryForObject" | "queryForList" | "queryForMap" | "update"
                | "batchUpdate",
                true,
            ) => {
                if first.taint.any() {
                    self.hit(Rule::Sql, node);
                }
                Value::default()
            }
            // search(name, filter, controls) and search(name, filter, filterArgs, controls); the
            // two-argument form matches exact attribute values, not a filter.
            // Spring's LdapTemplate takes (base, filter, ...) the same way.
            (DirContext, "search", true) | (LdapTemplate, "search" | "searchForObject", true)
                if values.len() >= 3 =>
            {
                if values[1].taint.any() {
                    self.hit(Rule::Ldap, node);
                }
                Value::default()
            }
            (XPathFactory, "newInstance", false) => Value::typed(XPathFactory),
            (XPathFactory, "newXPath", true) => Value::typed(XPath),
            (XPath, "compile" | "evaluate" | "evaluateExpression", true) => {
                if first.taint.any() {
                    self.hit(Rule::XPath, node);
                }
                Value::default()
            }
            (Paths, "get", false) | (Path, "of", false) => Value {
                taint: values
                    .iter()
                    .fold(Taint::default(), |taint, value| taint | value.taint),
                ..Value::typed(Path)
            },
            (Path, "resolve" | "resolveSibling", true) => Value {
                taint: receiver.taint | first.taint,
                ..Value::typed(Path)
            },
            (Path, "normalize", true) => clean(Path),
            (Path, "toAbsolutePath", true) => same(Path),
            (Path, "toFile", true) => same(File),
            (File, "toPath", true) => same(Path),
            (File | Path, "getPath" | "getAbsolutePath" | "toString", true) => same(String),
            (File, "getCanonicalPath", true) => clean(String),
            (File, "getCanonicalFile", true) => clean(File),
            (File, "getAbsoluteFile", true) => same(File),
            (
                File,
                "exists" | "isFile" | "isDirectory" | "delete" | "list" | "listFiles" | "mkdir"
                | "mkdirs" | "length" | "createNewFile",
                true,
            ) => {
                if receiver.taint.slash() {
                    self.hit(Rule::Traversal, node);
                }
                Value::default()
            }
            (
                Files,
                "readAllBytes" | "readString" | "readAllLines" | "lines" | "list" | "walk"
                | "newInputStream" | "newOutputStream" | "newBufferedReader" | "newBufferedWriter"
                | "write" | "writeString" | "createFile" | "delete" | "deleteIfExists" | "exists",
                false,
            )
            | (ServletContext, "getResource" | "getResourceAsStream", true) => {
                if first.taint.slash() {
                    self.hit(Rule::Traversal, node);
                }
                Value::default()
            }
            (Files, "copy" | "move", false) => {
                if values
                    .iter()
                    .take(2)
                    .any(|value| value.kind == Path && value.taint.slash())
                {
                    self.hit(Rule::Traversal, node);
                }
                Value::default()
            }
            (Runtime, "getRuntime", false) => Value::typed(Runtime),
            (Runtime, "exec", true) => {
                // A requester-set environment (LD_PRELOAD, PATH, ...) also controls the process.
                let environment = values
                    .get(1)
                    .is_some_and(|env| state.content(*env).taint.any());
                if command_is_tainted(&values[..values.len().min(1)]) || environment {
                    self.hit(Rule::Command, node);
                }
                Value::default()
            }
            (ProcessBuilder, "command", true) if !values.is_empty() => {
                let command = state.command(&values);
                if let Some(builder) = receiver.object.and_then(|id| state.builders.get_mut(&id)) {
                    builder.command = Some(command);
                }
                receiver
            }
            (ProcessBuilder, "directory" | "redirectErrorStream", true) => receiver,
            (ProcessBuilder, "start", true) => {
                if receiver
                    .object
                    .and_then(|id| state.builders.get(&id))
                    .is_some_and(|builder| builder.command == Some(true))
                {
                    self.hit(Rule::Command, node);
                }
                Value::default()
            }
            _ => {
                for value in values.into_iter().chain([receiver]) {
                    state.forget(value);
                }
                Value::default()
            }
        }
    }

    /// A call on a local list or map whose contents are tracked. Elements stay exact for adds,
    /// inserts, removals, gets and puts with constant indexes and keys; any other write mixes
    /// the contents. Returns `None` when the receiver is not tracked.
    fn collection_call(
        &mut self,
        receiver: Value<'src>,
        name: &str,
        values: &[Value<'src>],
        literal: bool,
        state: &mut State<'src>,
    ) -> Option<Value<'src>> {
        let id = receiver.object?;
        let values: Vec<_> = values.iter().map(|value| state.content(*value)).collect();
        let collection = state.collections.get_mut(&id)?;
        let index = |value: &Value<'_>| match value.constant {
            Constant::Int(index) if literal => usize::try_from(index).ok(),
            _ => None,
        };
        let content = collection.content();
        let mut mixed = None;
        let result = match (&mut *collection, name, values.as_slice()) {
            (
                _,
                "size" | "isEmpty" | "contains" | "containsKey" | "containsValue" | "indexOf",
                _,
            ) => Value::default(),
            (Collection::List(variants), "add", [item]) => {
                for items in variants {
                    items.push(*item);
                }
                Value::default()
            }
            (Collection::List(variants), "add", [at, item])
                if index(at).is_some_and(|at| variants.iter().all(|items| at <= items.len())) =>
            {
                let at = index(at).unwrap_or_default();
                for items in variants {
                    items.insert(at, *item);
                }
                Value::default()
            }
            (Collection::List(variants), "remove" | "get" | "set", [at, rest @ ..])
                if rest.len() == usize::from(name == "set")
                    && index(at)
                        .is_some_and(|at| variants.iter().all(|items| at < items.len())) =>
            {
                let at = index(at).unwrap_or_default();
                let mut result: Option<Value<'src>> = None;
                for items in variants {
                    let item = match (name, rest.first()) {
                        ("remove", _) => items.remove(at),
                        ("set", Some(new)) => std::mem::replace(&mut items[at], *new),
                        _ => items[at],
                    };
                    result = Some(result.map_or(item, |old| old.merge(item)));
                }
                result.unwrap_or_default()
            }
            // Any other index may be any position; reading does not change the list.
            (Collection::List(_), "get", [_]) => Value {
                taint: content.taint,
                predictable: content.predictable,
                ..Value::default()
            },
            (Collection::List(variants), "clear", []) => {
                *variants = vec![Vec::new()];
                Value::default()
            }
            (Collection::Map(entries), "put", [key, item]) if key.constant != Constant::Unknown => {
                match entries.iter_mut().find(|(known, _)| *known == key.constant) {
                    Some((_, old)) => std::mem::replace(old, *item),
                    None => {
                        entries.push((key.constant, *item));
                        Value::default()
                    }
                }
            }
            (Collection::Map(entries), "get" | "getOrDefault" | "remove", [key, rest @ ..])
                if key.constant != Constant::Unknown
                    && rest.len() <= usize::from(name == "getOrDefault") =>
            {
                let found = entries.iter().position(|(known, _)| *known == key.constant);
                match (found, name) {
                    (Some(at), "remove") => entries.remove(at).1,
                    (Some(at), _) => entries[at].1,
                    (None, _) => rest.first().copied().unwrap_or_default(),
                }
            }
            (Collection::Mixed(_), "add" | "put" | "set", _) => {
                mixed = Some(super::fold(values.iter().copied()));
                Value::default()
            }
            // The keys of a map tracked entry by entry are constants.
            (Collection::Map(_), "keySet", []) => Value::default(),
            // Reads leave the contents as they are: a key or index only picks among them.
            // `getOrDefault` may also return its default.
            (
                _,
                "get" | "getOrDefault" | "iterator" | "values" | "keySet" | "stream" | "toArray"
                | "getFirst" | "getLast",
                rest,
            ) => {
                let fallback = match (name, rest) {
                    ("getOrDefault", [_, fallback]) => *fallback,
                    _ => Value::default(),
                };
                Value {
                    taint: content.taint | fallback.taint,
                    predictable: content.predictable || fallback.predictable,
                    ..Value::default()
                }
            }
            // Removing shifts positions and these views can write, so the exact contents are lost,
            // but none of them adds its arguments.
            (_, "remove" | "listIterator" | "entrySet" | "subList", _) => {
                mixed = Some(Value::default());
                Value {
                    taint: content.taint,
                    predictable: content.predictable,
                    ..Value::default()
                }
            }
            _ => {
                mixed = Some(super::fold(values.iter().copied()));
                Value::default()
            }
        };
        if let Some(added) = mixed {
            *collection = collection.mixed(added);
        }
        Some(Value {
            object: None,
            class: None,
            static_type: false,
            ..result
        })
    }
}
