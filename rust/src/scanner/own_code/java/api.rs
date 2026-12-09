use tree_sitter::Node;

use super::{children, field, Analyzer, Constant, CookieState, Kind, Rule, State, Value};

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
    if first.tainted {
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
        args[1].tainted
            && matches!(args[0].constant, Constant::Text(arg) if arg.eq_ignore_ascii_case(shell))
    })
}

pub(super) fn sequence<'src>(values: &[Value<'src>]) -> Value<'src> {
    Value {
        tainted: values.iter().any(|value| value.tainted),
        elements: (values.len() <= 64).then(|| {
            values
                .iter()
                .enumerate()
                .filter(|(_, value)| value.tainted)
                .fold(0, |mask, (at, _)| mask | 1 << at)
        }),
        predictable: values.iter().any(|value| value.predictable),
        command: Some(command_is_tainted(values)),
        ..Value::default()
    }
}

/// Whether the argument is the literal `""` or `null`. A local's constant does not count: it
/// can be stale inside a loop, whose body is analysed once.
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

impl<'src> Analyzer<'src> {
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

        let kind = field(node, "type")
            .map(|ty| self.imports.kind(self.text(ty)))
            .unwrap_or_default();
        let values = self.arguments(node, state);
        if let Some(body) = children(node).find(|child| child.kind() == "class_body") {
            self.escape(body, state);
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
                tainted: first.tainted || second.tainted,
                ..Value::typed(kind)
            },
            FileReader | FileWriter | FileInputStream | FileOutputStream | RandomAccessFile => {
                if first.tainted {
                    self.hit(Rule::Traversal, node);
                }
                Value::typed(kind)
            }
            ProcessBuilder | StringBuilder => {
                let id = node.start_byte();
                let contents = if kind == ProcessBuilder {
                    Value {
                        command: Some(command_is_tainted(&values)),
                        ..Value::default()
                    }
                } else {
                    Value {
                        tainted: first.tainted,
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
                tainted: first.tainted,
                predictable: first.predictable,
                ..Value::typed(kind)
            },
            _ => {
                for value in values {
                    state.forget(value);
                }
                Value::typed(kind)
            }
        }
    }

    pub(super) fn call(&mut self, node: Node<'_>, state: &mut State<'src>) -> Value<'src> {
        use Kind::*;

        let name = field(node, "name")
            .map(|name| self.text(name))
            .unwrap_or("");
        let receiver = self.value(field(node, "object"), state);
        let values = self.arguments(node, state);
        let first = values.first().copied().unwrap_or_default();
        let instance = !receiver.static_type;
        let source = |kind| Value {
            kind,
            tainted: true,
            ..Value::default()
        };
        let carry = |kind, value: Value<'src>| Value {
            kind,
            tainted: value.tainted,
            predictable: value.predictable,
            ..Value::default()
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
                tainted: receiver.element_tainted(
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
                tainted: receiver.tainted || first.tainted,
                predictable: receiver.predictable || first.predictable,
                ..Value::default()
            },
            (StringBuilder, "append", true) => {
                if let Some(builder) = receiver.object.and_then(|id| state.builders.get_mut(&id)) {
                    builder.tainted |= first.tainted;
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
                    tainted: first.tainted,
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
                if first.tainted {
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
                if first.tainted {
                    self.hit(Rule::Sql, node);
                }
                Value::default()
            }
            (Paths, "get", false) | (Path, "of", false) => Value {
                tainted: values.iter().any(|value| value.tainted),
                ..Value::typed(Path)
            },
            (Path, "resolve" | "resolveSibling", true) => Value {
                tainted: receiver.tainted || first.tainted,
                ..Value::typed(Path)
            },
            (Path, "normalize" | "toAbsolutePath", true) => carry(Path, receiver),
            (Path, "toFile", true) => carry(File, receiver),
            (File, "toPath", true) => carry(Path, receiver),
            (File | Path, "getPath" | "getAbsolutePath" | "toString", true) => {
                carry(String, receiver)
            }
            (File, "getCanonicalPath", true) => carry(String, receiver),
            (File, "getCanonicalFile" | "getAbsoluteFile", true) => carry(File, receiver),
            (
                File,
                "exists" | "isFile" | "isDirectory" | "delete" | "list" | "listFiles" | "mkdir"
                | "mkdirs" | "length" | "createNewFile",
                true,
            ) => {
                if receiver.tainted {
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
                if first.tainted {
                    self.hit(Rule::Traversal, node);
                }
                Value::default()
            }
            (Files, "copy" | "move", false) => {
                if values
                    .iter()
                    .take(2)
                    .any(|value| value.kind == Path && value.tainted)
                {
                    self.hit(Rule::Traversal, node);
                }
                Value::default()
            }
            (Runtime, "getRuntime", false) => Value::typed(Runtime),
            (Runtime, "exec", true) => {
                if command_is_tainted(&values[..values.len().min(1)]) {
                    self.hit(Rule::Command, node);
                }
                Value::default()
            }
            (ProcessBuilder, "command", true) if !values.is_empty() => {
                if let Some(builder) = receiver.object.and_then(|id| state.builders.get_mut(&id)) {
                    builder.command = Some(command_is_tainted(&values));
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
}
