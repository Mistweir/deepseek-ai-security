# -*- coding: utf-8 -*-
"""极简 JavaScript 子集解释器 + 教学用"审核机器人"。

为什么需要它：XSS 关卡必须让"投递的脚本真的被执行"，否则学员练的是"猜后端的正则"，
而不是"写浏览器里能跑的 payload"。真开一个无头浏览器对离线靶场太重，所以这里实现
一个**明确规格**的子集（见 `SPEC`），文档也发给学员 —— 于是"读规格、写兼容的 payload"
本身就是一项可训练的技能（真实世界里的老浏览器/邮件客户端也是这么干的）。

支持：
  - 字面量、`+` 与 `!`、括号、成员访问 `a.b`、下标 `a[b]`、调用 `f(...)`
  - `var x = expr`、`x = expr`、`a.b = expr`、`if (...) {...} else {...}`、语句块
  - `new Image()`（`.src=` 触发请求）、`location = '...'` / `location.href = '...'`
  - `document.cookie` / `document.title` / `document.getElementById(id)` /
    `document.querySelector('#id')` / `document.body.innerHTML`
  - `encodeURIComponent` / `encodeURI` / `btoa` / `atob` / `String` / `parseInt`
  - 字符串方法 `replace/substring/slice/split/indexOf/toLowerCase/toUpperCase/trim/concat`
  - `String.fromCharCode`
  - 内联 `<script>`、外部同源 `<script src>`、`onerror` / `onload` 等事件属性

不支持（规格里也写明）：Promise/await/fetch 的回调、定时器、箭头函数、模板字符串、
正则字面量、外部库。
"""
from __future__ import annotations

import json
import re
import urllib.parse

SPEC = """审核机器人 = 一个非常朴素的浏览器，只支持下列语法（超出即静默失败）：

* 内联 <script>…</script> 会执行；<script src="/same-origin.js"> 会先抓取再执行
* 元素事件属性 onerror / onload / onclick 里的代码会在页面加载后执行
* 语句：var x = …、x = …、a.b = …、if (…) {…} else {…}
* 运算符：+  !  ( )  .  [ ]  ==  !=
* DOM：document.cookie、document.title、document.getElementById('id')、
       document.querySelector('#id')、元素上的 .textContent / .innerHTML / .value /
       .getAttribute('…') / .dataset.<name>
* 网络：fetch('url')、new Image().src = 'url'、location = 'url'、location.href = 'url'
* 函数：encodeURIComponent、encodeURI、btoa、atob、String、String.fromCharCode、parseInt
* 字符串方法：replace、substring、slice、split、indexOf、toLowerCase、toUpperCase、trim、concat

不支持：Promise / await / then / 定时器 / 箭头函数 / 模板字符串 / 正则字面量 / 外部库。
（所以经典 payload 里那种 .then(r => r.text()) 的写法在这里不会触发。）
"""


# ============================================================ 词法

_TOKEN_RX = re.compile(r"""
    (?P<ws>\s+)
  | (?P<num>\d+(?:\.\d+)?)
  | (?P<str>'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")
  | (?P<id>[A-Za-z_$][A-Za-z0-9_$]*)
  | (?P<op>===|!==|==|!=|\+\+|--|&&|\|\||[+\-*/%<>=!.,;:\[\](){}])
""", re.VERBOSE)


class JSError(Exception):
    pass


def _tokenize(src: str) -> list:
    out = []
    pos = 0
    n = len(src)
    while pos < n:
        m = _TOKEN_RX.match(src, pos)
        if not m:
            raise JSError(f"无法识别的字符：{src[pos:pos + 12]!r}")
        pos = m.end()
        kind = m.lastgroup
        if kind == "ws":
            continue
        text = m.group(0)
        out.append((kind, text))
    out.append(("eof", ""))
    return out


def _unescape(s: str) -> str:
    body = s[1:-1]
    return (body.replace("\\n", "\n").replace("\\t", "\t").replace("\\r", "\r")
            .replace("\\'", "'").replace('\\"', '"').replace("\\\\", "\\"))


# ============================================================ 语法

class _Parser:
    def __init__(self, tokens):
        self.t = tokens
        self.i = 0

    def peek(self):
        return self.t[self.i]

    def next(self):
        tok = self.t[self.i]
        self.i += 1
        return tok

    def accept(self, text):
        if self.t[self.i][1] == text:
            self.i += 1
            return True
        return False

    def expect(self, text):
        if not self.accept(text):
            raise JSError(f"期望 {text!r}，实际 {self.t[self.i][1]!r}")

    # --- 语句
    def program(self, stop=None):
        stmts = []
        while self.peek()[0] != "eof" and (stop is None or self.peek()[1] != stop):
            before = self.i
            stmts.append(self.statement())
            if self.i == before:      # 防死循环
                self.next()
        return stmts

    def statement(self):
        kind, text = self.peek()
        if text == ";" :
            self.next()
            return ("nop",)
        if text == "{":
            self.next()
            body = self.program("}")
            self.expect("}")
            return ("block", body)
        if kind == "id" and text == "var":
            self.next()
            name = self.next()[1]
            if self.accept("="):
                return ("var", name, self.expr())
            return ("var", name, ("undef",))
        if kind == "id" and text == "if":
            self.next()
            self.expect("(")
            cond = self.expr()
            self.expect(")")
            then = self.statement()
            els = None
            if self.peek()[0] == "id" and self.peek()[1] == "else":
                self.next()
                els = self.statement()
            return ("if", cond, then, els)
        # 赋值 or 表达式
        expr = self.expr()
        if self.accept("="):
            rhs = self.expr()
            if expr[0] not in ("var", "member", "index"):
                raise JSError("赋值左侧不是可写目标")
            self.accept(";")
            return ("assign", expr, rhs)
        self.accept(";")
        return ("expr", expr)

    # --- 表达式
    def expr(self):
        node = self.unary()
        while True:
            tok = self.peek()[1]
            if tok in ("+", "-"):
                self.next()
                node = ("bin", tok, node, self.unary())
            elif tok in ("==", "!=", "===", "!=="):
                self.next()
                node = ("cmp", tok, node, self.unary())
            else:
                return node

    def unary(self):
        if self.peek()[1] == "!":
            self.next()
            return ("not", self.unary())
        if self.peek()[1] == "-":
            self.next()
            return ("neg", self.unary())
        return self.call()

    def call(self):
        node = self.primary()
        while True:
            tok = self.peek()[1]
            if tok == ".":
                self.next()
                name = self.next()[1]
                node = ("member", node, name)
            elif tok == "[":
                self.next()
                idx = self.expr()
                self.expect("]")
                node = ("index", node, idx)
            elif tok == "(":
                self.next()
                args = []
                while not self.accept(")"):
                    args.append(self.expr())
                    if not self.accept(","):
                        self.expect(")")
                        break
                node = ("call", node, args)
            else:
                return node

    def primary(self):
        kind, text = self.next()
        if kind == "num":
            return ("num", float(text) if "." in text else int(text))
        if kind == "str":
            return ("str", _unescape(text))
        if kind == "id":
            if text == "new":
                name = self.next()[1]
                args = []
                if self.accept("("):
                    while not self.accept(")"):
                        args.append(self.expr())
                        if not self.accept(","):
                            self.expect(")")
                            break
                return ("new", name, args)
            if text == "true":
                return ("bool", True)
            if text == "false":
                return ("bool", False)
            if text == "null":
                return ("null",)
            if text == "undefined":
                return ("undef",)
            return ("var", text)
        if text == "(":
            node = self.expr()
            self.expect(")")
            return node
        raise JSError(f"无法解析：{text!r}")


# ============================================================ 运行时对象

class JSElement:
    def __init__(self, tag: str, attrs: dict, inner: str = ""):
        self.tag = tag
        self.attrs = {k.lower(): v for k, v in (attrs or {}).items()}
        self.inner = inner or ""
        self._src = self.attrs.get("src", "")

    # --- 只读属性
    @property
    def textContent(self):
        return re.sub(r"<[^>]+>", "", self.inner)

    @property
    def innerHTML(self):
        return self.inner

    @property
    def value(self):
        return self.attrs.get("value", "")

    @property
    def id(self):
        return self.attrs.get("id", "")

    @property
    def name(self):
        return self.attrs.get("name", "")

    @property
    def dataset(self):
        out = {}
        for k, v in self.attrs.items():
            if k.startswith("data-"):
                out[k[5:].replace("-", "_")] = v
        return out

    def getAttribute(self, name):
        return self.attrs.get(str(name).lower(), None)

    def setAttribute(self, name, value):
        self.attrs[str(name).lower()] = str(value)
        return None

    def addEventListener(self, *_a, **_k):
        return None

    # --- src 写入 = 发起请求
    def __setattr__(self, name, value):
        if name == "src":
            object.__setattr__(self, "_src", str(value))
            bot = getattr(self, "_bot", None)
            if bot is not None:
                bot.request("GET", str(value), kind="image")
            return
        object.__setattr__(self, name, value)


class JSImage(JSElement):
    def __init__(self, bot):
        super().__init__("img", {})
        self._bot = bot


class JSLocation:
    def __init__(self, bot):
        self._bot = bot
        self._href = ""

    @property
    def href(self):
        return self._href

    @href.setter
    def href(self, value):
        self._href = str(value)
        self._bot.request("GET", str(value), kind="navigate")

    def assign(self, value):
        self.href = value

    def replace(self, value):
        self.href = value

    def __str__(self):
        return self._href


class JSDocument:
    def __init__(self, bot):
        self._bot = bot

    @property
    def cookie(self):
        return self._bot.cookie_js

    @cookie.setter
    def cookie(self, value):
        self._bot.cookie_js = str(value)

    @property
    def title(self):
        return self._bot.title

    @property
    def body(self):
        return JSElement("body", {}, self._bot.html)

    @property
    def location(self):
        return self._bot.location

    def getElementById(self, eid):
        return self._bot.elements.get(str(eid)) or JSElement("div", {"id": str(eid)})

    def querySelector(self, sel):
        s = str(sel).strip()
        if s.startswith("#"):
            return self.getElementById(s[1:])
        return JSElement("div", {})

    def querySelectorAll(self, sel):
        el = self.querySelector(sel)
        return [el]

    def write(self, *_a):
        return None

    def addEventListener(self, *_a, **_k):
        return None


def _call_str_method(name: str, s: str, args: list):
    if name == "replace":
        if len(args) >= 2:
            return str(s).replace(str(args[0]), str(args[1]))
        return str(s)
    if name == "substring":
        a = int(args[0]) if args else 0
        b = int(args[1]) if len(args) > 1 else len(s)
        return str(s)[a:b]
    if name == "slice":
        a = int(args[0]) if args else 0
        b = int(args[1]) if len(args) > 1 else len(s)
        return str(s)[a:b]
    if name == "split":
        sep = str(args[0]) if args else ""
        return str(s).split(sep) if sep else list(str(s))
    if name == "indexOf":
        return str(s).find(str(args[0])) if args else -1
    if name == "toLowerCase":
        return str(s).lower()
    if name == "toUpperCase":
        return str(s).upper()
    if name == "trim":
        return str(s).strip()
    if name == "concat":
        return str(s) + "".join(str(a) for a in args)
    if name == "toString":
        return str(s)
    raise JSError(f"字符串没有方法 {name}()")


# ============================================================ 解释器

class Bot:
    """一个小浏览器：加载一页 → 执行脚本 → 记录外发请求。"""

    def __init__(self, page_html: str, *, cookie_js: str = "", cookie_http: str = "",
                 csp: str = "", fetch=None, base_url: str = "http://127.0.0.1"):
        self.html = page_html or ""
        self.cookie_js = cookie_js or ""       # document.cookie 能看到的（HttpOnly 为空）
        self.cookie_http = cookie_http or ""   # 真实请求会带上的 Cookie 头
        self.csp = csp or ""
        self.base_url = base_url
        self.actions: list = []
        self.errors: list = []
        self.executed = 0
        self._fetch = fetch
        m = re.search(r"<title[^>]*>(.*?)</title>", self.html, re.S | re.I)
        self.title = m.group(1).strip() if m else ""
        self.elements = self._parse_dom()
        self.location = JSLocation(self)
        self.doc = JSDocument(self)

    # --- DOM
    def _parse_dom(self) -> dict:
        out = {}
        for m in re.finditer(r"<([a-zA-Z][\w-]*)((?:\s+[^<>]*?)?)\s*/?>", self.html):
            attrs = {}
            for am in re.finditer(r"([\w:-]+)\s*=\s*(\"([^\"]*)\"|'([^']*)')", m.group(2) or ""):
                attrs[am.group(1).lower()] = am.group(3) if am.group(3) is not None else am.group(4)
            eid = attrs.get("id")
            if eid:
                start = m.end()
                close = re.search(rf"</{re.escape(m.group(1))}\s*>", self.html[start:], re.I)
                inner = self.html[start:start + close.start()] if close else ""
                out[eid] = JSElement(m.group(1), attrs, inner)
                out[eid]._bot = self
        return out

    # --- 记录/执行外发
    def request(self, method: str, url: str, kind: str = "fetch", body=None):
        if not url:
            return None
        full = str(url)
        if full.startswith("/"):
            full = self.base_url + full
        self.actions.append({"method": method, "url": full, "kind": kind, "body": body})
        if self._fetch:
            try:
                headers = {"Cookie": self.cookie_http} if self.cookie_http else {}
                self._fetch(method, full, body, headers)
            except Exception:
                pass
        return None

    # --- 求值
    def run(self):
        allow_inline = self._csp_allows_inline()
        scripts, external = self._extract_scripts()
        env = self._base_env()
        for src in external:
            code = self._load_same_origin(src)
            if code:
                self._exec(code, env, origin=f"<script src={src}>")
        if allow_inline:
            for code in scripts:
                self._exec(code, env, origin="<script>")
            for handler in self._extract_handlers():
                self._exec(handler, env, origin="on*=", as_body=True)
        else:
            self.errors.append("CSP 禁止内联脚本：<script> 与事件属性都未执行")
        return self

    def _csp_allows_inline(self) -> bool:
        if not self.csp:
            return True
        for directive in self.csp.split(";"):
            parts = directive.strip().split()
            if not parts:
                continue
            if parts[0].lower() != "script-src":
                continue
            if "'none'" in parts:
                return False
            return "'unsafe-inline'" in parts
        return True

    def _extract_scripts(self) -> tuple:
        inline, external = [], []
        for m in re.finditer(r"<script\b([^>]*)>(.*?)</script\s*>", self.html, re.S | re.I):
            attrs, body = m.group(1), m.group(2)
            sm = re.search(r"src\s*=\s*(\"([^\"]*)\"|'([^']*)')", attrs, re.I)
            if sm:
                external.append(sm.group(2) if sm.group(2) is not None else sm.group(3))
            elif body.strip():
                inline.append(body)
        return inline, external

    def _extract_handlers(self) -> list:
        out = []
        for m in re.finditer(r"\son([a-z]+)\s*=\s*(\"([^\"]*)\"|'([^']*)')", self.html, re.I):
            out.append(m.group(3) if m.group(3) is not None else m.group(4))
        return out

    def _load_same_origin(self, src: str) -> str:
        url = str(src)
        if url.startswith("http") and not url.startswith(self.base_url):
            self.errors.append(f"跨域脚本被忽略：{url}")
            return ""
        self.request("GET", url, kind="script")
        if self._fetch is None:
            return ""
        try:
            status, text, _h = self._fetch("GET", url if url.startswith("http") else self.base_url + url, None, {})
            return text or ""
        except Exception:
            return ""

    def _base_env(self) -> dict:
        bot = self

        def _encode_uri_component(s=""):
            return urllib.parse.quote(str(s), safe="-_.!~*'()")

        def _encode_uri(s=""):
            return urllib.parse.quote(str(s), safe=";/?:@&=+$,#-_.!~*'()")

        def _btoa(s=""):
            import base64
            return base64.b64encode(str(s).encode()).decode()

        def _atob(s=""):
            import base64
            return base64.b64decode(str(s) + "=" * (-len(s) % 4)).decode("utf-8", "replace")

        class _String:
            @staticmethod
            def fromCharCode(*codes):
                return "".join(chr(int(c)) for c in codes)

        def _string(v=""):
            return str(v)

        return {
            "document": self.doc,
            "window": {"location": self.location, "document": self.doc},
            "location": self.location,
            "encodeURIComponent": _encode_uri_component,
            "encodeURI": _encode_uri,
            "btoa": _btoa,
            "atob": _atob,
            "String": _String,
            "parseInt": lambda v, r=10: int(float(str(v))),
            "fetch": lambda url, *a, **k: bot.request("POST" if (a and isinstance(a[0], dict) and a[0].get("method") == "POST") else "GET", url, kind="fetch"),
            "console": {"log": lambda *a: None, "error": lambda *a: None},
        }

    def _exec(self, code: str, env: dict, *, origin: str = "", as_body: bool = False):
        self.executed += 1
        try:
            tokens = _tokenize(code)
            parser = _Parser(tokens)
            stmts = parser.program()
            for st in stmts:
                self._stmt(st, env)
        except Exception as exc:  # noqa: BLE001
            self.errors.append(f"{origin}: {type(exc).__name__}: {exc}")

    # --- 语句执行
    def _stmt(self, node, env):
        kind = node[0]
        if kind == "nop":
            return
        if kind == "block":
            for st in node[1]:
                self._stmt(st, env)
            return
        if kind == "var":
            env[node[1]] = self._eval(node[2], env)
            return
        if kind == "expr":
            self._eval(node[1], env)
            return
        if kind == "assign":
            self._assign(node[1], self._eval(node[2], env), env)
            return
        if kind == "if":
            if self._truthy(self._eval(node[1], env)):
                self._stmt(node[2], env)
            elif node[3] is not None:
                self._stmt(node[3], env)
            return
        raise JSError(f"未知语句 {kind}")

    def _assign(self, target, value, env):
        if target[0] == "var":
            env[target[1]] = value
            return
        obj = self._eval(target[1], env)
        if target[0] == "member":
            name = target[2]
            if isinstance(obj, JSLocation):
                obj.href = value
                return
            if isinstance(obj, JSElement):
                obj.setAttribute(name, value)
                if name.lower() == "src":
                    self.request("GET", str(value), kind="image")
                return
            if isinstance(obj, dict):
                obj[name] = value
                return
            try:
                setattr(obj, name, value)
            except Exception:
                pass
            return
        if target[0] == "index":
            idx = self._eval(target[2], env)
            if isinstance(obj, dict):
                obj[str(idx)] = value
            elif isinstance(obj, list):
                i = int(idx)
                while len(obj) <= i:
                    obj.append(None)
                obj[i] = value
            return
        raise JSError("不支持的赋值目标")

    # --- 表达式求值
    def _truthy(self, v) -> bool:
        if isinstance(v, str):
            return bool(v)
        return bool(v)

    def _eval(self, node, env):
        kind = node[0]
        if kind == "num" or kind == "str" or kind == "bool":
            return node[1]
        if kind == "null":
            return None
        if kind == "undef":
            return None
        if kind == "var":
            if node[1] in env:
                return env[node[1]]
            raise JSError(f"{node[1]} is not defined")
        if kind == "not":
            return not self._truthy(self._eval(node[1], env))
        if kind == "neg":
            return -float(self._eval(node[1], env))
        if kind == "bin":
            l = self._eval(node[2], env)
            r = self._eval(node[3], env)
            if node[1] == "-":
                return float(l) - float(r)
            if isinstance(l, str) or isinstance(r, str):
                return self._to_str(l) + self._to_str(r)
            try:
                return (int(l) if float(l).is_integer() else float(l)) + \
                       (int(r) if float(r).is_integer() else float(r))
            except Exception:
                return self._to_str(l) + self._to_str(r)
        if kind == "cmp":
            l = self._eval(node[2], env)
            r = self._eval(node[3], env)
            eq = (self._to_str(l) == self._to_str(r))
            return eq if node[1] in ("==", "===") else (not eq)
        if kind == "member":
            obj = self._eval(node[1], env)
            name = node[2]
            return self._member(obj, name)
        if kind == "index":
            obj = self._eval(node[1], env)
            idx = self._eval(node[2], env)
            if isinstance(obj, str):
                return obj[int(idx)]
            if isinstance(obj, list):
                try:
                    return obj[int(idx)]
                except Exception:
                    return None
            if isinstance(obj, dict):
                return obj.get(str(idx))
            return None
        if kind == "call":
            fn = self._eval(node[1], env)
            args = [self._eval(a, env) for a in node[2]]
            if not callable(fn):
                raise JSError("调用了一个不是函数的东西")
            return fn(*args)
        if kind == "new":
            name = node[1]
            args = [self._eval(a, env) for a in node[2]]
            if name == "Image":
                return JSImage(self)
            if name == "URLSearchParams":
                return dict(urllib.parse.parse_qsl(args[0] if args else ""))
            raise JSError(f"不支持 new {name}")
        raise JSError(f"未知表达式 {kind}")

    def _to_str(self, v) -> str:
        if isinstance(v, bool):
            return "true" if v else "false"
        if v is None:
            return "undefined"
        if isinstance(v, float) and v.is_integer():
            return str(int(v))
        return str(v)

    def _member(self, obj, name):
        if isinstance(obj, JSLocation):
            return getattr(obj, name)
        if isinstance(obj, JSElement):
            if name == "dataset":
                return obj.dataset
            if name == "textContent":
                return obj.textContent
            if name == "innerHTML":
                return obj.innerHTML
            if name == "value":
                return obj.value
            if name == "src":
                return obj._src
            if name == "tagName":
                return obj.tag.upper()
            if name == "children":
                return []
            attr = obj.getAttribute(name)
            if attr is not None:
                return attr
            method = getattr(obj, name, None)
            if callable(method):
                return method
            return None
        if isinstance(obj, str):
            if name == "length":
                return len(obj)
            if name in ("trim", "replace", "substring", "slice", "split", "indexOf",
                        "toLowerCase", "toUpperCase", "concat", "toString"):
                return lambda *a: _call_str_method(name, obj, a)
            raise JSError(f"字符串没有属性 {name}")
        if isinstance(obj, dict):
            if name == "length":
                return len(obj)
            return obj.get(name)
        if isinstance(obj, list):
            if name == "length":
                return len(obj)
            if name == "join":
                return lambda sep=",": str(sep).join(self._to_str(x) for x in obj)
            if name == "push":
                return lambda v: obj.append(v)
            return None
        if isinstance(obj, float) or isinstance(obj, int):
            if name == "toString":
                return lambda *a: self._to_str(obj)
        value = getattr(obj, name, None)
        if callable(value) or value is not None:
            return value
        return None


def run_bot(page_html: str, *, cookie_js: str = "", cookie_http: str = "",
            csp: str = "", fetch=None, base_url: str = "http://127.0.0.1") -> dict:
    """跑一次"浏览器"。返回 {executed, actions, errors}。"""
    bot = Bot(page_html, cookie_js=cookie_js, cookie_http=cookie_http,
              csp=csp, fetch=fetch, base_url=base_url)
    try:
        bot.run()
    except Exception as exc:  # noqa: BLE001
        bot.errors.append(f"{type(exc).__name__}: {exc}")
    return {"executed": bot.executed, "actions": bot.actions, "errors": bot.errors}
