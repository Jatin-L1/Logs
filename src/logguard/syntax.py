"""Tree-sitter adapters and control-flow facts shared by all language frontends."""

import re
from functools import lru_cache
from hashlib import sha256

import tree_sitter_java
import tree_sitter_javascript
import tree_sitter_python
import tree_sitter_typescript
from tree_sitter import Language, Parser

from .model import Event, Function, Handler, Module

IDENTIFIER = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\Z")
SECRET = re.compile(
    r"password|passwd|credential|(?:access|refresh|auth|bearer)[_ -]?token|api[_ -]?key|"
    r"authorization|private[_ -]?key|secret|session[_ -]?id|credit[_ -]?card|social[_ -]?security|"
    r"\b(?:token|ssn|email|phone|headers|cookie|request\.body)\b|"
    r"os\.environ|process\.env|System\.getenv|"
    r"gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{16,}",
    re.I,
)
FUNCTIONS = set(
    "function_definition function_declaration generator_function_declaration "
    "function_expression generator_function arrow_function method_definition "
    "method_declaration constructor_declaration lambda lambda_expression".split()
)
CLASSES = {"class_definition", "class_declaration", "record_declaration", "interface_declaration"}
CALLS = {"call", "call_expression", "method_invocation", "new_expression", "object_creation_expression"}
IMPORTS = {"import_statement", "import_from_statement", "import_declaration"}
HANDLERS = {"except_clause", "catch_clause"}
BRANCHES = set(
    "if_statement elif_clause else_clause conditional_expression ternary_expression "
    "for_statement enhanced_for_statement for_in_statement while_statement do_statement "
    "switch_statement switch_expression match_statement with_statement "
    "finally_clause case_clause switch_case switch_default comprehension "
    "boolean_operator binary_expression conditional_access_expression except_group_clause".split()
)
TERMINALS = {
    "return_statement",
    "throw_statement",
    "raise_statement",
    "break_statement",
    "continue_statement",
    "yield_statement",
}
LITERALS = set(
    "string string_literal template_string concatenated_string text_block "
    "character_literal comment line_comment block_comment regex integer float number "
    "decimal_integer_literal decimal_floating_point_literal".split()
)
LEVELS = {"trace", "debug", "info", "warn", "warning", "error", "exception", "critical", "fatal"}
LEVEL_VALUE = {
    "trace": 0,
    "debug": 0,
    "info": 1,
    "warn": 2,
    "warning": 2,
    "error": 3,
    "exception": 3,
    "critical": 4,
    "fatal": 4,
}
LOGGER_FACTORY = {
    "logging.getLogger": "python",
    "logging": "python",
    "structlog.get_logger": "python",
    "loguru.logger": "python",
    "pino": "javascript",
    "pino.pino": "javascript",
    "winston.createLogger": "javascript",
    "bunyan.createLogger": "javascript",
    "log4js.getLogger": "javascript",
    "LoggerFactory.getLogger": "java",
    "LogManager.getLogger": "java",
    "Logger.getLogger": "jul",
}
RULES = [
    ("transaction", r"(?:^|\.)(?:transaction|beginTransaction|commit|rollback|setAutoCommit)$"),
    (
        "database",
        r"(?:^|\.)(?:query|executemany|executeQuery|executeUpdate|findMany|findUnique|insertOne|aggregate)$|(?:db|cursor|session|repository|stmt|statement)\.(?:execute|save|flush|delete)$",
    ),
    ("timeout", r"(?:^|\.)(?:wait_for|timeout|orTimeout|timeoutAfter)$"),
    ("retry", r"(?:^|\.)(?:retry|backoff|retrying|RetryTemplate)(?:\.|$)"),
    (
        "authentication",
        r"(?:^|\.)(?:authenticate|authorize|verifyToken|verify_token|check_permission|checkPermission|jwt\.decode|hashpw)$",
    ),
    ("resource cleanup", r"\.(?:close|aclose|release|dispose|shutdown|disconnect|unlink)$"),
    (
        "network",
        r"(?:socket|net|websocket|WebSocket|smtplib|ssh|redis)(?:\.|$)|\.(?:connect|reconnect|recv|sendall|accept)$",
    ),
    (
        "file I/O",
        r"^(?:open$|io\.open$|os\.open$|fs\.|node:fs|Files\.|FileInputStream|FileOutputStream)|\.(?:readFile|writeFile|read_text|write_text|read_bytes|write_bytes|fopen)$",
    ),
    (
        "background job",
        r"(?:^|\.)(?:create_task|ensure_future|gather|run_in_executor|submit|enqueue|apply_async|runAsync|supplyAsync|allSettled)$|(?:^|\.)Promise\.all$",
    ),
    (
        "external API",
        r"^(?:fetch$|(?:requests|httpx|aiohttp)\.(?:request|get|post|put|patch|delete|head|options|stream)$|axios(?:\.|$)|urllib\.request\.(?:urlopen|urlretrieve)$|HttpClient\.)|(?:client|http|api)\.(?:send|request|fetch|post|get|exchange)$",
    ),
    (
        "third-party service",
        r"(?:^|\.)(?:stripe|boto3|s3|twilio|sendgrid|sqs|firebase|KafkaProducer|kafka)(?:\.|$)",
    ),
    (
        "critical business operation",
        r"(?:^|\.)(?:charge|refund|capture_payment|capturePayment|reserveInventory|publishOrder)$",
    ),
]
RULES = [(label, re.compile(expression)) for label, expression in RULES]


@lru_cache
def language(name):
    grammar = {
        "Python": tree_sitter_python.language,
        "JavaScript": tree_sitter_javascript.language,
        "TypeScript": tree_sitter_typescript.language_typescript,
        "TSX": tree_sitter_typescript.language_tsx,
        "Java": tree_sitter_java.language,
    }[name]
    return Language(grammar())


def parse(name, data):
    return Parser(language(name)).parse(data).root_node


def value(node):
    return node.text.decode("utf-8", errors="replace") if node is not None else ""


def field(node, name):
    return node.child_by_field_name(name)


def structural_children(node):
    return [
        child
        for child in node.named_children
        if child.type not in {"comment", "line_comment", "block_comment"}
    ]


def descendants(node):
    pending = [node]
    while pending:
        current = pending.pop()
        yield current
        pending.extend(reversed(current.named_children))


def classify(name):
    for category, pattern in RULES:
        if pattern.search(name):
            return category
    return ""


def call_name(node):
    if node.type == "method_invocation":
        return ".".join(filter(None, (value(field(node, "object")), value(field(node, "name")))))
    for key in ("function", "constructor", "type"):
        child = field(node, key)
        if child is not None:
            return value(child).replace("?.", ".")
    return ""


def import_facts(node, lang):
    raw = value(node)
    if lang == "Python":
        if node.type == "import_from_statement":
            module = value(field(node, "module_name"))
            names = node.children_by_field_name("name")
            return {
                value(field(n, "alias")) or value(n): module + ":" + (value(field(n, "name")) or value(n))
                for n in names
                if IDENTIFIER.fullmatch(value(field(n, "alias")) or value(n))
            }
        return {
            value(field(n, "alias")) or value(n).split(".")[0]: value(field(n, "name"))
            or value(n).split(".")[0]
            for n in node.children_by_field_name("name")
        }
    if lang == "Java":
        match = re.fullmatch(r"import\s+(?:static\s+)?([\w.]+)\s*;", raw)
        return {match[1].split(".")[-1]: match[1]} if match else {}
    source = value(field(node, "source"))[1:-1]
    if not re.fullmatch(r"[\w@./:-]{1,240}", source):
        return {}
    bindings = {}
    for child in descendants(node):
        if child.type == "import_specifier":
            name = value(field(child, "name"))
            bindings[value(field(child, "alias")) or name] = source + ":" + name
        if child.type == "namespace_import":
            bindings[value(child.named_children[-1])] = source
        if child.type == "import_clause" and child.named_children:
            first = child.named_children[0]
            if first.type == "identifier":
                bindings[value(first)] = source + ":default" if source.startswith(".") else source
    return bindings


def canonical(name, imports):
    head, _, tail = name.partition(".")
    prefix = imports.get(head, head).replace(":", ".")
    return ".".join(filter(None, (prefix, tail)))


def binding(node):
    if node.type in {
        "assignment",
        "assignment_expression",
        "augmented_assignment",
        "augmented_assignment_expression",
        "named_expression",
    }:
        return field(node, "left") or field(node, "name"), field(node, "right") or field(node, "value")
    if node.type == "variable_declarator":
        return field(node, "name"), field(node, "value")
    return None, None


def logger_bindings(root, imports, lang):
    candidates, counts = {}, {}
    for node in descendants(root):
        left, right = binding(node)
        if left is None:
            continue
        for name_node in descendants(left):
            if name_node.type == "identifier":
                name = value(name_node)
                counts[name] = counts.get(name, 0) + 1
        name = value(left)
        if right is None or not re.fullmatch(r"[A-Za-z_$][\w$]*", name):
            continue
        ancestor = node.parent
        while ancestor and ancestor.type in {
            "expression_statement",
            "lexical_declaration",
            "variable_declaration",
            "export_statement",
            "field_declaration",
        }:
            ancestor = ancestor.parent
        scope = ""
        if ancestor == root:
            scope = "module"
        elif lang == "Java" and ancestor and ancestor.type == "class_body":
            scope = value(field(ancestor.parent, "name"))
            if not {"static", "final"} <= set(re.findall(r"\w+", value(node.parent).split("=")[0])):
                continue
        factory = call_name(right) if right.type in CALLS else value(right)
        resolved = canonical(factory, imports)
        framework = LOGGER_FACTORY.get(resolved) or LOGGER_FACTORY.get(factory)
        if (
            scope
            and framework
            and (lang == "Java" or resolved != factory or factory.partition(".")[0] in imports)
        ):
            candidates[name] = f"{framework}|{scope}|{node.start_point.row + 1}"
    if lang == "Python":
        for name, target in imports.items():
            if target in {"logging", "loguru:logger"} and counts.get(name, 0) == 0:
                candidates[name] = "python|module|1"
    return {name: framework for name, framework in candidates.items() if counts.get(name, 0) <= 1}


def sanitized_lines(root, raw):
    # Preserve line numbering while masking literals and comments, including multiline strings.
    safe = bytearray(raw)
    pending = [root]
    while pending:
        node = pending.pop()
        if node.type not in LITERALS:
            pending.extend(node.named_children)
            continue
        for index in range(node.start_byte, node.end_byte):
            if safe[index] not in {10, 13}:
                safe[index] = 42
    return safe.decode("utf-8", errors="replace").splitlines()


def scope_nodes(node):
    pending = [node]
    while pending:
        current = pending.pop()
        if current.type in FUNCTIONS | CLASSES:
            continue
        yield current
        pending.extend(reversed(current.named_children))


def make_handler(node, key, lang, lines, repeated):
    body = field(node, "body") or next((n for n in node.named_children if n.type == "block"), None)
    statements = structural_children(body) if body else []
    first = statements[0] if statements else None
    terminal = statements[-1] if statements else None
    rethrow_types = {"throw_statement", "raise_statement"}
    error_scope = not body or not body.has_error
    header = (
        next((child for child in node.named_children if child.type == "catch_formal_parameter"), None)
        if lang == "Java"
        else field(node, "value")
    )
    if header and header.type == "as_pattern":
        header = header.named_children[0]
    if lang == "Java" and header:
        header = next((n for n in header.named_children if n.type == "catch_type"), None)
    types = re.findall(r"[A-Za-z_$][\w$]*", value(header))
    broad = (
        lang not in {"Python", "Java"}
        or not types
        or bool({"Exception", "BaseException", "Throwable"} & set(types))
    )
    reraises = terminal is not None and terminal.type in rethrow_types
    complex_exit = any(
        item.type in rethrow_types
        for stmt in statements[: -1 if reraises else None]
        for item in scope_nodes(stmt)
    )
    line = node.start_point.row + 1
    if first:
        insertion_line, column = first.start_point.row + 1, first.start_point.column
    elif body and lang != "Python":
        insertion_line, column = body.end_point.row + 1, body.end_point.column - 1
    else:
        insertion_line, column = line, -1
    exits = [
        item.start_point.row + 1
        for stmt in statements
        for item in scope_nodes(stmt)
        if item.type in TERMINALS
    ]
    return Handler(
        key,
        line,
        insertion_line,
        node.end_point.row + 1,
        column,
        broad,
        reraises,
        complex_exit,
        error_scope,
        min(exits, default=0),
        types,
        "\n".join(lines[line - 1 : min(insertion_line + 1, len(lines))])[:480],
        repeated,
    )


def event_for(node, route, imports, loggers, lines):
    line, column = node.start_point.row + 1, node.start_point.column
    preview = lines[line - 1][:240] if line <= len(lines) else ""
    end = node.end_point.row + 1
    if node.type in {"return_statement", "assert_statement"}:
        if node.type == "assert_statement":
            return Event(
                line, column, end, "assertion", "throw", route, "unexpected state", preview=preview
            )
        raw = value(node)
        if route and re.search(r"\b(?:401|403)\b", raw):
            return Event(
                line,
                column,
                end,
                "denial response",
                "decision",
                route,
                "authorization denial",
                preview=preview,
            )
        return None
    if node.type in {"throw_statement", "raise_statement"}:
        if any(marker.startswith("catch:") for marker in route) and (
            not node.named_children
            or (node.type == "throw_statement" and node.named_children[0].type == "identifier")
        ):
            return None
        raw = value(node)
        # FastAPI turns these expected client responses into HTTP status codes.
        expression = node.named_children[0] if node.named_children else None
        if expression is not None and expression.type == "call":
            target = canonical(call_name(expression), imports)
            arguments = field(expression, "arguments")
            first = arguments.named_children[0] if arguments and arguments.named_children else None
            status = value(first)
            if target in {"fastapi.HTTPException", "starlette.exceptions.HTTPException"} and re.fullmatch(
                r"(?:status_code\s*=\s*)?4[0-9]{2}", status
            ):
                return None
        if re.match(
            r"(?:raise|throw(?: new)?)\s+(?:ValueError|TypeError|ValidationError|"
            r"NotImplementedError|IllegalArgumentException|TypeError|RangeError)\b",
            raw,
        ):
            return None
        category = "unexpected state"
        if re.search(r"Unauthorized|Forbidden|Permission|Authentication|AccessDenied", value(node)):
            category = "authorization denial"
        elif re.search(r"Timeout", value(node)):
            category = "timeout"
        return Event(line, column, end, node.type, "throw", route, category, preview=preview)
    name = call_name(node)
    if not IDENTIFIER.fullmatch(name):
        function = field(node, "function")
        factory = field(function, "object") if function is not None else None
        if (
            factory is not None
            and factory.type == "call"
            and canonical(call_name(factory), imports) == "logging.getLogger"
        ):
            name = "logging." + value(field(function, "attribute"))
        else:
            return None
    receiver, _, tail = name.rpartition(".")
    method = tail.lower()
    if receiver and (
        receiver.split(".")[-1] in loggers
        or re.fullmatch(r"(?:this\.|self\.)?(?:log|logger|logging|console|[\w$]+Logger)", receiver)
    ):
        if method in LEVELS or method in {"severe", "log", "fine"}:
            args = field(node, "arguments")
            first = args.named_children[0] if args and args.named_children else None
            message = value(first)
            dynamic = bool(
                first
                and (
                    first.type in {"object", "dictionary"}
                    or (args and len(args.named_children) > 1)
                    or any(
                        child.type in {"interpolation", "template_substitution"}
                        for child in descendants(first)
                    )
                )
            )
            generic = {
                "error",
                "failed",
                "unexpected error",
                "an error occurred",
                "something went wrong",
                "error occurred",
                "operation failed",
                "exception caught",
                "unknown error",
            }
            phrase = message.strip('"\x27 .!?').lower()
            contextual = dynamic or (
                phrase not in generic and len(re.findall(r"[A-Za-z]{3,}", message)) >= 3
            )
            arg_text = value(args)
            sensitive = bool(
                SECRET.search(arg_text)
                or re.search(
                    r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}|AKIA[A-Z0-9]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----",
                    arg_text,
                )
            )
            mapped = {"severe": "error", "fine": "debug", "log": "info"}.get(method, method)
            if method == "log":
                explicit = message.rsplit(".", 1)[-1].lower()
                mapped = {"severe": "error", "fine": "debug", "notice": "info"}.get(explicit, explicit)
                if mapped not in LEVELS:
                    mapped = "info"
            return Event(
                line,
                column,
                end,
                name,
                "log",
                route,
                level=mapped,
                contextual=contextual,
                sensitive=sensitive,
                preview=preview,
                signature=sha256(value(args).encode()).hexdigest()[:16],
            )
    qualified = canonical(name, imports)
    category = classify(qualified) or classify(name)
    if not category and node.parent and node.parent.type in {"await", "await_expression"}:
        category = "asynchronous operation"
    return Event(
        line,
        column,
        end,
        name,
        "call",
        route,
        category,
        preview=preview,
        awaited=bool(node.parent and node.parent.type in {"await", "await_expression"}),
    )


def analyze_source(lang, raw):
    root = parse(lang, raw)
    if root.has_error:
        return Module([], {}, {}, False)
    imports = {}
    package = ""
    for node in root.named_children:
        if node.type in IMPORTS:
            imports.update(import_facts(node, lang))
        if node.type == "package_declaration":
            package = value(node).removeprefix("package").strip(" ;\n")
        if lang in {"JavaScript", "TypeScript", "TSX"}:
            for decl in node.named_children:
                left, right = binding(decl)
                if left and right and call_name(right) == "require":
                    args = field(right, "arguments")
                    module = value(args.named_children[0])[1:-1] if args and args.named_children else ""
                    if re.fullmatch(r"[\w@./:-]{1,240}", module) and IDENTIFIER.fullmatch(value(left)):
                        imports[value(left)] = module
    loggers = logger_bindings(root, imports, lang)
    lines = sanitized_lines(root, raw)
    module = Function("<module>", 1, len(lines))
    functions = [module]
    pending = [(root, module, [], "")]
    while pending:
        node, function, route, owner = pending.pop()
        key = str(node.start_byte)
        if node.type in CLASSES:
            owner = ".".join(filter(None, (owner, value(field(node, "name")))))
        if node.type in FUNCTIONS:
            name = value(field(node, "name"))
            if not name and node.parent:
                left, _ = binding(node.parent)
                name = value(left)
            if not IDENTIFIER.fullmatch(name):
                name = "<anonymous@" + str(node.start_point.row + 1) + ">"
            nested = function is not module
            scope = function.name if nested else owner
            function = Function(
                ".".join(filter(None, (scope, name))),
                node.start_point.row + 1,
                node.end_point.row + 1,
                nested=nested,
                asynchronous=any(child.type == "async" for child in node.children),
                column=node.start_point.column,
            )
            parameters = field(node, "parameters")
            if parameters:
                function.writes.extend(value(n) for n in descendants(parameters) if n.type == "identifier")
            functions.append(function)
            if (
                node.parent
                and node.parent.type == "export_statement"
                and any(child.type == "default" for child in node.parent.children)
            ):
                module.events.append(Event(function.start, 0, function.start, function.name, "default", []))
            route = []
        if node.type in HANDLERS:
            route = [*route, "catch:" + key]
            function.handlers.append(
                make_handler(node, key, lang, lines, any(marker.startswith("loop:") for marker in route))
            )
            if lang != "Python":
                parameter = field(node, "parameter")
                if parameter is None and node.type == "catch_clause":
                    parameter = next(
                        (n for n in node.named_children if n.type == "catch_formal_parameter"), None
                    )
                if parameter:
                    function.writes.extend(
                        value(n) for n in descendants(parameter) if n.type == "identifier"
                    )
            else:
                parameter = field(node, "value")
                if parameter and parameter.type == "as_pattern":
                    function.writes.append(value(field(parameter, "alias")))
        if node.type in CALLS or node.type in {
            "throw_statement",
            "raise_statement",
            "return_statement",
            "assert_statement",
        }:
            event = event_for(node, route, imports, loggers, lines)
            if event:
                function.events.append(event)
        if lang == "Java" and node.type in {
            "formal_parameter",
            "local_variable_declaration",
            "field_declaration",
        }:
            type_name = value(field(node, "type")).split("<")[0]
            if IDENTIFIER.fullmatch(type_name):
                if node.type == "formal_parameter":
                    declared = [field(node, "name")]
                else:
                    declared = [
                        field(declaration, "name")
                        for declaration in node.children_by_field_name("declarator")
                    ]
                function.types.update({value(item): type_name for item in declared if item is not None})
        left, _ = binding(node)
        if left:
            function.writes.extend(value(n) for n in descendants(left) if n.type == "identifier")
        if node.type in IMPORTS and function is not module:
            function.writes.extend(import_facts(node, lang))
        if node.type in {"try_statement", "try_with_resources_statement"}:
            handlers = [str(child.start_byte) for child in node.named_children if child.type in HANDLERS]
            body = field(node, "body")
            for child in reversed(node.named_children):
                marks = [*route, "try:" + ",".join(handlers)] if handlers and child == body else route
                pending.append((child, function, marks, owner))
            continue
        if node.type in BRANCHES:
            marker = (
                "loop"
                if node.type
                in {
                    "for_statement",
                    "enhanced_for_statement",
                    "for_in_statement",
                    "while_statement",
                    "do_statement",
                }
                else "branch"
            )
            for index, child in reversed(list(enumerate(node.named_children))):
                pending.append((child, function, [*route, f"{marker}:{key}/{index}"], owner))
        else:
            pending.extend((child, function, route, owner) for child in reversed(node.named_children))
    return Module(functions, imports, loggers, True, package)
