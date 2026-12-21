"""Fixture registry and defect-class metadata for the multi-class console.

This module is pure data plus read-only helpers: it loads ``fixtures/registry.json``,
validates it against ``schemas/FixtureRegistryV1.schema.json`` and exposes the
class display strings, plan-card templates and primitive budgets the console
renders.  It does not import a pipeline module and never computes a verdict.

The class identity is data, not a code path: every class below is a tuple of
(declared CWE, audited primitive, static certificate, reject path).  A class that
is not listed here is ``unsupported`` and is refused instead of guessed.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema

ROOT = Path(__file__).resolve().parent.parent
REGISTRY_PATH = ROOT / "fixtures" / "registry.json"
REGISTRY_SCHEMA_PATH = ROOT / "schemas" / "FixtureRegistryV1.schema.json"

DEFAULT_FIXTURE_ID = "stack-overflow-01"
DEFAULT_DEFECT_CLASS = "stack-buffer-overflow"
STACK_CLASS = "stack-buffer-overflow"


class RegistryError(ValueError):
    """The frozen fixture registry is missing, invalid or drifted."""


class UnknownFixtureError(KeyError):
    """The requested fixture id is not listed in the registry."""

    def __init__(self, fixture_id: str) -> None:
        self.fixture_id = fixture_id
        super().__init__(fixture_id)


class UnknownClassError(KeyError):
    """The requested defect class has no audited primitive in this build."""

    def __init__(self, defect_class: str) -> None:
        self.defect_class = defect_class
        super().__init__(defect_class)


# ---------------------------------------------------------------------------
# Audited primitives and their edit budgets
# ---------------------------------------------------------------------------
#: The only realizations the class machinery may select.  The budget mirrors
#: ``docs/interfaces/multiclass-v2.md`` section 4 and the frozen contracts.
PRIMITIVES: dict[str, dict[str, Any]] = {
    "length_guard": {
        "name_zh": "长度守卫",
        "name_en": "length guard",
        "code_bytes": 256,
        "data_bytes": 64,
        "sites": 1,
        "redirect_bytes": 5,
        "static_certificate": "length_guard",
        "certificate_zh": "站点 5 字节重定向、桩内含容量比较并跳回原目标",
        "certificate_en": "5-byte site redirect; the stub compares the capacity and jumps back",
    },
    "null_guard": {
        "name_zh": "空指针守卫",
        "name_en": "null guard",
        "code_bytes": 256,
        "data_bytes": 64,
        "sites": 1,
        "redirect_bytes": 5,
        "static_certificate": "null_guard",
        "certificate_zh": "站点 5 字节重定向、桩内测试 rdi 并在非空时跳回原目标",
        "certificate_en": "5-byte site redirect; the stub tests rdi and jumps back when non-null",
    },
    "bypass_call": {
        "name_zh": "调用旁路",
        "name_en": "call bypass",
        "code_bytes": 0,
        "data_bytes": 0,
        "sites": 1,
        "redirect_bytes": 0,
        "static_certificate": "bypass_call",
        "certificate_zh": "站点改写为 5 个 NOP，函数不再引用被抑制的目标",
        "certificate_en": (
            "the site becomes five NOPs; the function no longer references the target"
        ),
    },
    "format_literalize": {
        "name_zh": "格式字面量化",
        "name_en": "format literalize",
        "code_bytes": 256,
        "data_bytes": 64,
        "sites": 1,
        "redirect_bytes": 5,
        "static_certificate": "format_literalize",
        "certificate_zh": "站点 5 字节重定向、桩把 rsi 指向固定字面量并跳回原目标",
        "certificate_en": "5-byte site redirect; the stub points rsi at a fixed literal",
    },
    "dsl_site_guard": {
        "name_zh": "DSL 守卫（模型编写）",
        "name_en": "DSL site guard (model-authored)",
        "code_bytes": 256,
        "data_bytes": 64,
        "sites": 1,
        "redirect_bytes": 5,
        "static_certificate": "dsl_site_guard",
        "certificate_zh": "模型编写守卫程序，编译为字节后由通用证书校验形状与效果",
        "certificate_en": (
            "a model-authored guard program compiled to bytes, certified "
            "generically for shape and effects"
        ),
    },
}

# ---------------------------------------------------------------------------
# Defect classes: identity, Chinese display strings and plan-card templates
# ---------------------------------------------------------------------------
CLASSES: dict[str, dict[str, Any]] = {
    "stack-buffer-overflow": {
        "cwe": "CWE-121",
        "name_zh": "栈缓冲区溢出",
        "name_en": "Stack buffer overflow",
        "evidence_zh": "签名 G1-G4 证据：guest 动态观测已绑定",
        "evidence_en": "Signed G1-G4 evidence: guest observations are bound",
        "primitive": "length_guard",
        "summary_zh": "把越界写入挡在栈缓冲区容量之外",
        "summary_en": "Keep the overlong write outside the stack buffer capacity",
        "reject_path_zh": "输出固定错误到 fd 2 并以状态 1 退出",
        "reject_path_en": "write the fixed error to fd 2 and exit 1",
        "check_zh": "长度检查",
        "parameter_templates": [
            ("capacity_bytes", "目标容量 {value} 字节（含终止符）"),
            ("max_valid_input_bytes", "合法输入上限 {value} 字节"),
        ],
        "parameters_fallback_zh": "以目标缓冲区容量为界扫描输入长度",
        "parameters_fallback_en": "scan the input length against the destination capacity",
        "plan_note_zh": "仅在调用点写入一条 5 字节重定向，不改动原有函数体。",
        "plan_note_en": (
            "Only one 5-byte redirect is written at the call site; the body is unchanged."
        ),
    },
    "heap-buffer-overflow": {
        "cwe": "CWE-122",
        "name_zh": "堆缓冲区溢出",
        "name_en": "Heap buffer overflow",
        "evidence_zh": "CI guest 动态证据：冻结语料上的 V2/V3 判定已记录",
        "evidence_en": "CI guest evidence: V2/V3 verdicts on the frozen corpus are recorded",
        "primitive": "length_guard",
        "summary_zh": "把越界写入挡在堆缓冲区容量之外",
        "summary_en": "Keep the overlong write outside the heap buffer capacity",
        "reject_path_zh": "输出固定错误到 fd 2 并以状态 1 退出",
        "reject_path_en": "write the fixed error to fd 2 and exit 1",
        "check_zh": "长度检查",
        "parameter_templates": [
            ("capacity_bytes", "堆目标容量 {value} 字节（含终止符）"),
            ("max_valid_input_bytes", "合法输入上限 {value} 字节"),
            ("allocation_bytes", "映射大小 {value} 字节"),
        ],
        "parameters_fallback_zh": "以堆目标缓冲区容量为界扫描输入长度",
        "parameters_fallback_en": "scan the input length against the heap destination capacity",
        "plan_note_zh": "仅在调用点写入一条 5 字节重定向，不改动原有函数体。",
        "plan_note_en": (
            "Only one 5-byte redirect is written at the call site; the body is unchanged."
        ),
    },
    "buffer-over-read": {
        "cwe": "CWE-125",
        "name_zh": "越界读取",
        "name_en": "Buffer over-read",
        "evidence_zh": "CI guest 动态证据：冻结语料上的 V2/V3 判定已记录",
        "evidence_en": "CI guest evidence: V2/V3 verdicts on the frozen corpus are recorded",
        "primitive": "dsl_site_guard",
        "summary_zh": "在读取前检查缓冲区在容量内以 NUL 终止",
        "summary_en": "Check the buffer is NUL-terminated within capacity before the read",
        "reject_path_zh": "输出固定错误到 fd 2 并以状态 1 退出",
        "reject_path_en": "write the fixed error to fd 2 and exit 1",
        "check_zh": "有界 NUL 扫描",
        "parameter_templates": [
            ("capacity_bytes", "读取目标容量 {value} 字节（含终止符）"),
            ("max_valid_input_bytes", "合法输入上限 {value} 字节"),
        ],
        "parameters_fallback_zh": "在读取调用前有界扫描目标缓冲区，确认容量内存在 NUL",
        "parameters_fallback_en": (
            "bounded-scan the destination before the read call and require a NUL "
            "inside the capacity"
        ),
        "plan_note_zh": "仅在读取调用点写入一条 5 字节重定向，守卫扫描通过后跳回原目标。",
        "plan_note_en": (
            "One 5-byte redirect at the read call site; a passing scan jumps back "
            "to the original target."
        ),
    },
    "null-pointer-dereference": {
        "cwe": "CWE-476",
        "name_zh": "空指针解引用",
        "name_en": "NULL pointer dereference",
        "evidence_zh": "CI guest 动态证据：冻结语料上的 V2/V3 判定已记录",
        "evidence_en": "CI guest evidence: V2/V3 verdicts on the frozen corpus are recorded",
        "primitive": "null_guard",
        "summary_zh": "在复制调用前拦住空目标指针",
        "summary_en": "Stop a NULL destination before the copy call",
        "reject_path_zh": "输出固定错误到 fd 2 并以状态 1 退出，不访问空指针",
        "reject_path_en": "write the fixed error to fd 2 and exit 1 without touching NULL",
        "check_zh": "空指针检查",
        "parameter_templates": [],
        "parameters_fallback_zh": "测试复制调用前的目标指针（rdi）是否为空",
        "parameters_fallback_en": "test the destination pointer (rdi) before the copy call",
        "plan_note_zh": "空指针走拒绝路径，非空指针原样跳回原调用目标。",
        "plan_note_en": (
            "NULL follows the reject path; a non-null destination jumps back to the target."
        ),
    },
    "use-after-free": {
        "cwe": "CWE-416",
        "name_zh": "释放后使用",
        "name_en": "Use after free",
        "evidence_zh": "CI guest 动态证据：冻结语料上的 V2/V3 判定已记录",
        "evidence_en": "CI guest evidence: V2/V3 verdicts on the frozen corpus are recorded",
        "primitive": "bypass_call",
        "summary_zh": "抑制提前释放，使缓冲区在读取前保持有效",
        "summary_en": "Suppress the premature release so the buffer stays valid for the read",
        "reject_path_zh": "释放调用不再发生；进程结束时的页面泄漏已记录为限制",
        "reject_path_en": (
            "the release never happens; the page leak at exit is a recorded limitation"
        ),
        "check_zh": "释放点检查",
        "parameter_templates": [],
        "parameters_fallback_zh": "把释放调用点改写为 5 个 NOP，不新增代码或数据",
        "parameters_fallback_en": (
            "rewrite the release call site as five NOPs; no code or data is added"
        ),
        "plan_note_zh": "该方案只抑制释放，不回收页面；泄漏是已记录的限制，不是正确性声明。",
        "plan_note_en": (
            "The repair only suppresses the release; the leak is a recorded limitation."
        ),
    },
    "double-free": {
        "cwe": "CWE-415",
        "name_zh": "重复释放",
        "name_en": "Double free",
        "evidence_zh": "本地 Lima guest 动态证据：冻结语料上的 V2/V3 判定已记录",
        "evidence_en": (
            "Local Lima guest evidence: V2/V3 verdicts on the frozen corpus are recorded"
        ),
        "primitive": "bypass_call",
        "summary_zh": "抑制第二次释放，避免 glibc tcache 检测到重复释放而 abort",
        "summary_en": (
            "Suppress the second release so glibc tcache does not abort on the double free"
        ),
        "reject_path_zh": "第二次释放不再发生；第一次释放仍然执行",
        "reject_path_en": "the second release never happens; the first release still runs",
        "check_zh": "释放点检查",
        "parameter_templates": [],
        "parameters_fallback_zh": "把第二次 free 调用点改写为 5 个 NOP，不新增代码或数据",
        "parameters_fallback_en": (
            "rewrite the second free call site as five NOPs; no code or data is added"
        ),
        "plan_note_zh": "单站点抑制第二次释放；一般生命周期/所有权重写不在范围内。",
        "plan_note_en": (
            "Single-site suppression of the second release; general lifetime rewrites "
            "are out of scope."
        ),
    },
    "uncontrolled-format-string": {
        "cwe": "CWE-134",
        "name_zh": "不受控格式化字符串",
        "name_en": "Uncontrolled format string",
        "evidence_zh": "CI guest 动态证据：冻结语料上的 V2/V3 判定已记录",
        "evidence_en": "CI guest evidence: V2/V3 verdicts on the frozen corpus are recorded",
        "primitive": "format_literalize",
        "summary_zh": "把用户输入从格式参数降为数据参数",
        "summary_en": "Demote the user input from a format argument to data",
        "reject_path_zh": "输入永不被解释为转换指令；原样写出且不崩溃",
        "reject_path_en": "the input is never interpreted as a conversion directive",
        "check_zh": "格式参数检查",
        "parameter_templates": [
            ("max_valid_input_bytes", "合法输入上限 {value} 字节"),
            ("forbidden_byte", "禁止解释的字节 {value}"),
        ],
        "parameters_fallback_zh": "把格式参数替换为固定字面量，用户输入只作为数据",
        "parameters_fallback_en": (
            "replace the format argument with a fixed literal; user input stays data"
        ),
        "plan_note_zh": "固定字面量存放在预留可执行尾部，通过 RIP 相对寻址引用。",
        "plan_note_en": (
            "The fixed literal lives in the reserved executable tail, referenced RIP-relative."
        ),
    },
}

_CLASS_LOOKUP = {info["cwe"]: defect_class for defect_class, info in CLASSES.items()}
_REGISTRY: dict[str, Any] | None = None
_ENTRIES: list[dict[str, Any]] | None = None


# ---------------------------------------------------------------------------
# Registry access
# ---------------------------------------------------------------------------
def _read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise RegistryError(f"cannot read {path}: {error}") from error
    except json.JSONDecodeError as error:
        raise RegistryError(f"{path} is not valid JSON: {error}") from error
    if not isinstance(value, dict):
        raise RegistryError(f"{path} must contain a JSON object")
    return value


def _validate(registry: dict[str, Any]) -> None:
    try:
        schema = _read_json(REGISTRY_SCHEMA_PATH)
        jsonschema.validate(registry, schema)
    except jsonschema.ValidationError as error:
        raise RegistryError(
            f"fixture registry does not match its schema: {error.message}"
        ) from error
    seen: set[str] = set()
    for item in registry["fixtures"]:
        fixture_id = item["fixture_id"]
        if fixture_id in seen:
            raise RegistryError(f"duplicate fixture id in the registry: {fixture_id}")
        seen.add(fixture_id)


def registry() -> dict[str, Any]:
    """The validated registry document (cached; the file is frozen)."""
    global _REGISTRY
    if _REGISTRY is None:
        document = _read_json(REGISTRY_PATH)
        _validate(document)
        _REGISTRY = document
    return _REGISTRY


def _class_info_or_none(defect_class: str | None) -> dict[str, Any] | None:
    return CLASSES.get(defect_class) if isinstance(defect_class, str) else None


def _evidence_status_zh(status: str) -> str:
    if status == "signed_g1_g4":
        return "签名 G1-G4 动态证据"
    if status == "guest_verified":
        return "CI guest 动态证据：冻结语料上的 V2/V3 判定已记录"
    if status == "static_only":
        return "仅静态证据（动态判据 not_run）"
    return str(status)


def _entry_display(item: dict[str, Any]) -> dict[str, Any]:
    """One registry entry enriched with the class display data the console needs."""
    defect_class = item["defect_class"]
    info = _class_info_or_none(defect_class)
    name_zh = info["name_zh"] if info else defect_class
    name_en = info["name_en"] if info else defect_class
    primitive = info["primitive"] if info else None
    primitive_info = PRIMITIVES.get(primitive or "")
    return {
        **item,
        "display_name_zh": f"{item['fixture_id']} · {name_zh}",
        "display_name_en": f"{item['fixture_id']} · {name_en}",
        "class_name_zh": name_zh,
        "class_name_en": name_en,
        "evidence_zh": _evidence_status_zh(item["evidence"]),
        "evidence_en": (info["evidence_en"] if info else _evidence_status_zh(item["evidence"])),
        "primitive": primitive,
        "primitive_zh": primitive_info["name_zh"] if primitive_info else None,
        "primitive_en": primitive_info["name_en"] if primitive_info else None,
        "supported": info is not None and primitive in PRIMITIVES,
    }


def entries() -> list[dict[str, Any]]:
    """Every registry entry with evidence status and Chinese display strings."""
    global _ENTRIES
    if _ENTRIES is None:
        _ENTRIES = [_entry_display(item) for item in registry()["fixtures"]]
    return [dict(item) for item in _ENTRIES]


def entry(fixture_id: str | None) -> dict[str, Any]:
    """One registry entry; an unknown fixture is an explicit error, never a guess."""
    if not isinstance(fixture_id, str) or not fixture_id:
        raise UnknownFixtureError(str(fixture_id))
    for item in entries():
        if item["fixture_id"] == fixture_id:
            return item
    raise UnknownFixtureError(fixture_id)


def fixture_ids() -> list[str]:
    return [item["fixture_id"] for item in entries()]


def defect_class(fixture_id: str | None) -> str:
    """The frozen defect class of one registry fixture."""
    return str(entry(fixture_id)["defect_class"])


def display_name_zh(fixture_id: str | None) -> str:
    """Chinese display name of one registry fixture."""
    return str(entry(fixture_id)["display_name_zh"])


def evidence_zh(fixture_id: str | None) -> str:
    """Chinese evidence wording for one registry fixture (dynamic vs static only)."""
    return str(entry(fixture_id)["evidence_zh"])


def class_info(defect_class: str | None) -> dict[str, Any]:
    """Display strings and plan templates for one supported defect class."""
    info = _class_info_or_none(defect_class)
    if info is None:
        raise UnknownClassError(str(defect_class))
    return dict(info)


def class_for_cwe(cwe: str | None) -> str | None:
    """Map a declarator CWE to a supported class; unknown stays unknown."""
    return _CLASS_LOOKUP.get(str(cwe)) if isinstance(cwe, str) else None


def class_for_primitive(primitive: str | None) -> str | None:
    for defect_class, info in CLASSES.items():
        if info["primitive"] == primitive:
            return defect_class
    return None


def supported_classes() -> dict[str, str]:
    """Supported class id -> audited primitive (data the upload intake checks)."""
    return {
        defect_class: str(info["primitive"])
        for defect_class, info in CLASSES.items()
        if info["primitive"] in PRIMITIVES
    }


def primitive_info(primitive: str | None) -> dict[str, Any]:
    """Display strings and static certificate of one audited primitive."""
    info = PRIMITIVES.get(str(primitive))
    if info is None:
        raise UnknownClassError(str(primitive))
    return dict(info)


def primitive_budget(primitive: str | None) -> dict[str, Any]:
    """The allowed edit budget of one primitive (code, data, sites, redirect)."""
    info = PRIMITIVES.get(str(primitive))
    if info is None:
        raise UnknownClassError(str(primitive))
    return {
        "code_bytes": info["code_bytes"],
        "data_bytes": info["data_bytes"],
        "sites": info["sites"],
        "redirect_bytes": info["redirect_bytes"],
        "static_certificate": info["static_certificate"],
    }


def class_budget(defect_class: str | None) -> dict[str, Any]:
    """The allowed primitive budget of one class."""
    info = class_info(defect_class)
    budget = primitive_budget(info["primitive"])
    budget["primitive"] = info["primitive"]
    return budget


# ---------------------------------------------------------------------------
# Chinese copy for the plan cards and the deterministic assistant
# ---------------------------------------------------------------------------
def _format_value(value: Any) -> str:
    if isinstance(value, bool):
        return "是" if value else "否"
    return str(value)


def parameter_wording(
    defect_class: str | None,
    parameters: dict[str, Any] | None = None,
    *,
    literal_format: str | None = None,
) -> str:
    """Chinese phrase for the class-shaped parameters a plan card states.

    Parameter values come from the frozen contract/fixture metadata.  When they
    are absent the wording falls back to the primitive's shape instead of
    inventing a number.
    """
    info = class_info(defect_class)
    values = parameters if isinstance(parameters, dict) else {}
    parts: list[str] = []
    for key, template in info.get("parameter_templates", []):
        if key in values and values[key] is not None:
            parts.append(str(template).format(value=_format_value(values[key])))
    if literal_format:
        parts.append(f'固定字面量 "{literal_format}"')
    if parts:
        return "，".join(parts)
    return str(info["parameters_fallback_zh"])


def parameter_wording_en(
    defect_class: str | None,
    parameters: dict[str, Any] | None = None,
    *,
    literal_format: str | None = None,
) -> str:
    """English counterpart of :func:`parameter_wording` for the UI language switch."""
    info = class_info(defect_class)
    values = parameters if isinstance(parameters, dict) else {}
    parts: list[str] = []
    for key, template in info.get("parameter_templates", []):
        if key in values and values[key] is not None:
            parts.append(str(template).format(value=_format_value(values[key])))
    if literal_format:
        parts.append(f'fixed literal "{literal_format}"')
    if parts:
        return "; ".join(parts)
    return str(info["parameters_fallback_en"])


def _plan_copy(
    defect_class: str,
    *,
    function: str,
    address: str,
    instruction: str,
    parameters: dict[str, Any] | None,
    literal_format: str | None,
) -> dict[str, str]:
    info = class_info(defect_class)
    primitive = str(info["primitive"])
    primitive_info = PRIMITIVES[primitive]
    params_zh = parameter_wording(defect_class, parameters, literal_format=literal_format)
    params_en = parameter_wording_en(defect_class, parameters, literal_format=literal_format)
    reject_zh = str(info["reject_path_zh"])
    reject_en = str(info["reject_path_en"])
    # The legacy stack class names the instruction verbatim; the other classes
    # describe the site by address so no stack-specific wording leaks into them.
    site_zh = f"{address} 的 {instruction}" if defect_class == STACK_CLASS else f"调用点 {address}"
    site_en = (
        f"the {instruction} at {address}"
        if defect_class == STACK_CLASS
        else f"the call site at {address}"
    )
    return {
        "title_zh": (
            f"方案 A · {info['name_zh']}的{primitive_info['name_zh']}桩（审计原语 {primitive}）"
        ),
        "title_en": (
            f"Plan A · {info['name_en']} {primitive_info['name_en']} stub "
            f"(audited primitive {primitive})"
        ),
        "summary_zh": (
            f"把 {function} 中 {site_zh} 重定向到预留代码尾部的"
            f"{primitive_info['name_zh']}桩：{params_zh}；{reject_zh}。"
        ),
        "summary_en": (
            f"Redirect {site_en} in {function} to a "
            f"{primitive_info['name_en']} stub in the reserved code tail: {params_en}; "
            f"{reject_en}."
        ),
        "scope_zh": (
            f"仅替换该调用点的 5 字节 rel32 调用，不移动既有函数体；{info['plan_note_zh']}"
        ),
        "scope_en": (
            "Only the 5-byte rel32 call at the site is redirected; no function body is moved. "
            f"{info['plan_note_en']}"
        ),
    }


def _alternative_copy(
    defect_class: str,
    *,
    function: str,
    address: str,
) -> dict[str, dict[str, str]]:
    info = class_info(defect_class)
    check = str(info["check_zh"])
    return {
        "inline": {
            "title_zh": f"方案 B · 调用点内联{check}",
            "title_en": f"Plan B · inline {check} at the call site",
            "summary_zh": (
                f"在 {address} 前插入{check}与分支；但该调用点前没有足够空闲字节容纳检查代码，"
                "需要移动既有指令，超出允许的编辑范围。"
            ),
            "summary_en": (
                f"Insert a {check} and a branch before the call at {address}; the site has no "
                "spare bytes for the check without moving existing instructions, outside the "
                "allowed edit region."
            ),
            "scope_zh": "内联重写调用点前指令序列（未获批准的可编辑区）。",
            "scope_en": (
                "Inline rewrite of the instruction sequence before the call "
                "(outside the approved editable region)."
            ),
        },
        "entry": {
            "title_zh": f"方案 C · {function} 入口处提前拒绝",
            "title_en": f"Plan C · reject early at the {function} entry",
            "summary_zh": (
                f"在 {function} 入口检查输入并提前退出；这需要搬移参数解析逻辑，"
                "且会改变现有合法用例的行为，契约风险高。"
            ),
            "summary_en": (
                f"Reject invalid input at {function}'s entry; this requires relocating argument "
                "parsing and changes currently valid behaviour, a high contract risk."
            ),
            "scope_zh": "函数入口重写与参数解析搬移（未批准）。",
            "scope_en": "Entry rewrite and argument-parsing relocation (not approved).",
        },
    }


def plan_card(
    defect_class: str | None,
    *,
    function: str,
    address: str,
    instruction: str,
    parameters: dict[str, Any] | None = None,
    literal_format: str | None = None,
) -> dict[str, dict[str, str] | str]:
    """Class-aware copy for the three plan cards (A feasible, B/C refused).

    Only class A carries the audited primitive, its capacity/parameters and the
    reject path.  B and C are the same rejected alternatives for every class and
    therefore never mention a primitive-specific buffer size.
    """
    defect_class = str(defect_class)
    class_info(defect_class)
    return {
        "a": _plan_copy(
            defect_class,
            function=function,
            address=address,
            instruction=instruction,
            parameters=parameters,
            literal_format=literal_format,
        ),
        **{
            key: value
            for key, value in _alternative_copy(
                defect_class, function=function, address=address
            ).items()
        },
    }


def assistant_note(defect_class: str | None, locale: str | None = "zh-Hans") -> str:
    """One class-aware sentence for the deterministic assistant fallback.

    The signed stack fixture keeps its historical replies: this returns an empty
    string for that class so no existing sentence changes.
    """
    if not isinstance(defect_class, str) or defect_class in ("", STACK_CLASS):
        return ""
    try:
        info = class_info(defect_class)
    except UnknownClassError:
        return ""
    if locale == "en":
        return (
            f"Defect class: {info['name_en']} ({info['cwe']}); "
            f"audited primitive: {PRIMITIVES[info['primitive']]['name_en']}; "
            f"reject path: {info['reject_path_en']}. Dynamic criteria are not_run on this host."
        )
    return (
        f"缺陷类别：{info['name_zh']}（{info['cwe']}）；"
        f"审计原语：{PRIMITIVES[info['primitive']]['name_zh']}；"
        f"拒绝路径：{info['reject_path_zh']}；本机动态判据为 not_run。"
    )


def reset_cache() -> None:
    """Test helper: drop the cached registry so a changed file is re-read."""
    global _REGISTRY, _ENTRIES
    _REGISTRY = None
    _ENTRIES = None
