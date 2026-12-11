"""Shared syntax facts. Positions are one-based lines and zero-based byte columns."""

from dataclasses import dataclass, field


@dataclass
class Event:
    line: int
    column: int
    end: int
    name: str
    kind: str
    route: list[str]
    category: str = ""
    level: str = ""
    contextual: bool = False
    sensitive: bool = False
    preview: str = ""
    signature: str = ""
    awaited: bool = False


@dataclass
class Handler:
    key: str
    line: int
    first: int
    last: int
    indent: int
    broad: bool
    reraises: bool
    complex_exit: bool
    error_scope: bool
    first_exit: int
    types: list[str]
    preview: str
    repeated: bool


@dataclass
class Function:
    name: str
    start: int
    end: int
    events: list[Event] = field(default_factory=list)
    handlers: list[Handler] = field(default_factory=list)
    writes: list[str] = field(default_factory=list)
    nested: bool = False
    asynchronous: bool = False
    types: dict[str, str] = field(default_factory=dict)
    column: int = 0


@dataclass
class Module:
    functions: list[Function]
    imports: dict[str, str]
    loggers: dict[str, str]
    valid: bool
    package: str = ""

    @classmethod
    def from_json(cls, value):
        functions = []
        for item in value["functions"]:
            item["events"] = [Event(**event) for event in item["events"]]
            item["handlers"] = [Handler(**handler) for handler in item["handlers"]]
            functions.append(Function(**item))
        return cls(functions, value["imports"], value["loggers"], value["valid"], value["package"])
