"""Resolve auditable, statically visible call edges and exception routes."""

import posixpath
from collections import defaultdict
from dataclasses import dataclass
from pathlib import PurePosixPath

from .model import Event, Function
from .repository import LANGUAGES


@dataclass
class Site:
    key: str
    path: str
    language: str
    function: Function

    def label(self):
        return f"{self.path}:{self.function.start} {self.function.name}"


@dataclass
class Edge:
    caller: str
    target: str
    event: Event


def python_modules(path):
    parts = list(PurePosixPath(path).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    yield ".".join(parts)
    if parts and parts[0] in {"src", "lib"}:
        yield ".".join(parts[1:])


class Graph:
    def __init__(self, modules, languages):
        self.sites = {}
        self.by_path = defaultdict(lambda: defaultdict(list))
        self.callers = defaultdict(list)
        self.edges = []
        self.options = {}
        self.python = defaultdict(set)
        self.java = defaultdict(set)
        self.modules = modules
        for path, module in modules.items():
            lang = languages[path]
            if lang == "Python":
                for name in python_modules(path):
                    self.python[name].add(path)
            for function in module.functions:
                key = f"{path}:{function.start}:{function.column + 1}:{function.name}"
                self.sites[key] = Site(key, path, lang, function)
                self.by_path[path][function.name].append(key)
                if lang == "Java" and "." in function.name:
                    owner = function.name.rsplit(".", 1)[0]
                    self.java[".".join(filter(None, (module.package, owner)))].add(path)
        for path, module in modules.items():
            for event in module.functions[0].events if module.functions else ():
                if event.kind == "default":
                    self.by_path[path]["<default>"].extend(self.by_path[path].get(event.name, ()))
        for site in self.sites.values():
            for event in site.function.events:
                if event.kind != "call":
                    continue
                target = self.resolve(site, event.name)
                if target:
                    edge = Edge(site.key, target, event)
                    self.edges.append(edge)
                    self.callers[target].append(edge)
                    self.options[(site.key, event.line, event.column)] = target

    def exact(self, paths, name):
        hits = {key for path in paths for key in self.by_path[path].get(name, ())}
        return next(iter(hits)) if len(hits) == 1 else None

    def resolve(self, site, name):
        owner = site.function.name.rpartition(".")[0]
        if name.startswith(("self.", "cls.", "this.")) and owner:
            return self.exact([site.path], owner + "." + name.split(".", 1)[1])
        if "." not in name:
            if site.function.name != "<module>":
                target = self.exact([site.path], site.function.name + "." + name)
                if target:
                    return target
            if owner:
                target = self.exact([site.path], owner + "." + name)
                if target:
                    return target
        direct = self.exact([site.path], name)
        if direct:
            return direct
        head, _, tail = name.partition(".")
        module = self.modules[site.path]
        if (
            head in site.function.writes
            and site.function.name != "<module>"
            and not (site.language == "Java" and head in site.function.types)
        ):
            return None
        imported = module.imports.get(head, "")
        source, _, symbol = imported.partition(":")
        if site.language == "Python" and source:
            if source.startswith("."):
                levels = len(source) - len(source.lstrip("."))
                current = list(python_modules(site.path))[-1].split(".")
                package = current if site.path.endswith("/__init__.py") else current[:-1]
                if levels > len(package):
                    return None
                source = ".".join(filter(None, (*package[: len(package) + 1 - levels], source[levels:])))
            candidates = set(self.python.get(source, ()))
            if "." not in source and not imported.startswith("."):
                parent = posixpath.dirname(site.path)
                candidates.update(
                    path
                    for path in (
                        posixpath.join(parent, source + ".py"),
                        posixpath.join(parent, source, "__init__.py"),
                    )
                    if path in self.modules
                )
            components = [part for part in (symbol, tail) if part]
            target = ".".join(components)
            if target:
                local = self.exact(candidates, target)
                if local:
                    return local
                # from package import module; module.fn()
                if symbol and tail:
                    return self.exact(self.python.get(source + "." + symbol, ()), tail)
        if site.language == "Java" and tail:
            receiver = site.function.types.get(head, head)
            qualified = module.imports.get(receiver) or ".".join(filter(None, (module.package, receiver)))
            return self.exact(self.java.get(qualified, ()), receiver.split(".")[-1] + "." + tail)
        if site.language in {"JavaScript", "TypeScript", "TSX"} and source.startswith("."):
            candidate = posixpath.normpath(posixpath.join(posixpath.dirname(site.path), source))
            paths = [candidate]
            suffix = PurePosixPath(candidate).suffix
            base = candidate[: -len(suffix)] if suffix else candidate
            for ext, lang in LANGUAGES.items():
                if lang in {"JavaScript", "TypeScript", "TSX"}:
                    paths.extend((base + ext, candidate + "/index" + ext))
            target = ".".join(filter(None, (symbol, tail)))
            if target == "default":
                exports = module_default_candidates(paths, self.by_path)
                return next(iter(exports)) if len(exports) == 1 else None
            return self.exact(paths, target)
        return None


def module_default_candidates(paths, indexes):
    return {key for path in paths for key in indexes[path].get("<default>", ())}
