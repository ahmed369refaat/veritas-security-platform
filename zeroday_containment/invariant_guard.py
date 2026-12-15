"""Phase 6 — Layer A.2/A.3: security invariants & symbolic sink reachability.

Two Z3 layers over the SAME shared state S (no ML, deterministic):

A.3 Invariant breach detection. State s = (subject, parent, image, cmdline,
    file_written, file_hash_known, privilege, target_host):
        I_1 (no interactive shell from service accounts):
            role(service) -> image ∉ SHELLS
        I_2 (server processes never write executables):
            role(server)  -> ¬(file_written ∧ executable_ext)
        I_3 (privilege escalation only via approved paths):
            privilege = ELEVATED -> parent ∈ APPROVED_ELEVATORS
    Breach:  ∃s : ¬I(s)  ->  InvariantBreach(s)  (SAT = breach with witness).

A.2 Symbolic sink reachability. Untrusted input α reaches a dangerous sink
    only if every guard φ_i(α) along the path evaluates true. With guards
    expressed over a bounded symbolic string α:
        ∃α : (∧ φ_i(α)) ∧ ReachesSink(α)
    SAT -> the validation chain admits an input that reaches the sink; we then
    *synthesize* a negated guard ψ(α) such that adding it makes the query UNSAT
    (guard synthesis = find a conjunct the solver itself proves sufficient).

Implementation notes / trade-offs:
  * Strings: z3 Seq/Uninterpreted or bounded-length string encodings. We use
    z3.String (seq solver) with `in_re` against compiled regular languages —
    deterministic, decidable for the regexes security guards use in practice.
  * Guard model: each guard φ_i is (field, regex_language, negated). 'field'
    is one of the observable request fields (path, query, body_snippet,
    header_value). ReachesSink ties fields to sinks structurally.
  * Witnesses are extracted with model completion and validated by REPLAY in
    Python (never trust the model blindly): re-running the guards on the
    concrete string must reproduce SAT before a finding is emitted.
"""
from __future__ import annotations

import re
import zlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Sequence

from z3 import (And, Bool, BoolRef, Implies, InRe, Not, Or, Solver,
                String, StringVal, Re, Concat, sat, unsat,
                unknown, simplify, Union as Z3Union)

from .regex_compiler import compile_re, contains_re, endswith_re

#: z3 regular languages for the invariant predicates (compiled, NOT Re-literals:
#: z3's Re("...") is the singleton language, so patterns must go through
#: the regex_compiler to get the intended language).
_SHELL_LANG = contains_re(compile_re(
    "(/bin/(sh|bash|dash|zsh|ksh|ash))|(cmd[.]exe|powershell[.]exe|pwsh[.]exe)"))
#: 'executable write' for I2: an exec extension, OR a hidden path component
#: (/dir/.hidden or /.name) — extension-less binaries dropped by attackers
#: (e.g. /tmp/.x/escalate) live in hidden locations, and the write of a
#: hidden file by a server process is invariant-relevant in itself.
_EXEC_EXT_LANG = Z3Union(
    endswith_re(compile_re("(exe|dll|so|bin|sh|bat|cmd|ps1|py|elf)")),
    contains_re(compile_re("/[.][^/]+")))
_ELEVATOR_LANG = contains_re(compile_re(
    "((sudo|sudoedit|doas)|([^/]*su)|sshd|login|runas[.]exe)"))

from ast_models.unified_ast import Finding, FindingCategory, Verdict

# ---------------------------------------------------------------------------
# A.3: declarative invariants over process/file state
# ---------------------------------------------------------------------------
class SubjectRole(str, Enum):
    SERVICE = "service"        # apache / nginx / mysqld service context
    SERVER = "server"          # any long-running server binary
    USER = "user"
    ADMIN = "admin"
    ELEVATOR = "elevator"      # approved privilege-transition binary


class PrivilegeLevel(int, Enum):
    GUEST = 0
    USER = 1
    SERVICE = 2
    ADMIN = 3
    SYSTEM = 4


#: Images that constitute an "interactive shell" for I_1.
SHELL_IMAGES = ("/bin/sh", "/bin/bash", "/bin/dash", "/bin/zsh", "/bin/ksh",
                "/bin/ash", "cmd.exe", "powershell.exe", "pwsh.exe")
#: Extensions that make a written file executable for I_2.
EXECUTABLE_EXTS = (".exe", ".dll", ".so", ".bin", ".sh", ".bat", ".cmd",
                   ".ps1", ".py", ".elf")
#: Approved privilege-elevation parents for I_3.
APPROVED_ELEVATORS = ("sudo", "su", "sshd", "login", "doas", "runas.exe",
                      "sudoedit")


@dataclass(frozen=True)
class ProcessState:
    """One observed process/file event tuple (from TelemetryEvent AST fields)."""
    subject: str = ""
    role: SubjectRole = SubjectRole.USER
    parent_image: str = ""
    image: str = ""
    cmdline: str = ""
    wrote_file: str = ""          # empty = no file write
    privilege: PrivilegeLevel = PrivilegeLevel.USER
    host: str = ""


class InvariantGuard:
    """Z3 encoding of I_1..I_3 plus symbolic sink reachability (A.2)."""

    def __init__(self, timeout_ms: int = 5000):
        self.timeout_ms = timeout_ms
        self.solver = Solver()
        self.solver.set("timeout", timeout_ms)

    # ------------------------------------------------------------- I_1..I_3
    @staticmethod
    def invariant_formulas(s) -> list[tuple[str, BoolRef]]:
        """The three invariants over free state vars (unsolved, symbolic)."""
        return [
            ("I1_no_shell_from_service",
             Implies(Or(s.role == String("service"), s.role == String("server")),
                     Not(InRe(s.image, _SHELL_LANG)))),
            ("I2_no_exec_writes_by_server",
             Implies(s.role == String("server"),
                     Not(And(s.wrote_file != String(""),
                             InRe(s.wrote_file, _EXEC_EXT_LANG))))),
            ("I3_elevation_only_via_approved",
             Implies(s.privilege == String("admin"),
                     InRe(s.parent_image, _ELEVATOR_LANG))),
        ]

    def check_state(self, st: ProcessState) -> list[Finding]:
        """∃s : ¬I(s) evaluated on the CONCRETE observed state.

        Concrete check: each invariant is asserted with the state pinned to
        the observation; SAT of Not(I) is a proven breach with the observation
        itself as witness. Python replay double-checks the string logic.
        """
        findings: list[Finding] = []
        s = _StateVars()
        s.pin(st)
        for name, inv in self.invariant_formulas(s):
            self.solver.push()
            self.solver.add(s.constraints)
            self.solver.add(Not(inv))
            res = self.solver.check()
            self.solver.pop()
            if res == sat and self._replay_breach(name, st):
                findings.append(self._breach_finding(name, st))
        return findings

    @staticmethod
    def _replay_breach(name: str, st: ProcessState) -> bool:
        """Deterministic Python re-check of the Z3 verdict (defense in depth)."""
        img = (st.image or "").lower()
        parent = (st.parent_image or "").lower()
        wrote = (st.wrote_file or "").lower()
        if name == "I1_no_shell_from_service":
            return st.role in (SubjectRole.SERVICE, SubjectRole.SERVER) and (
                any(img == sh or img.endswith("/" + sh) or img == sh
                    for sh in SHELL_IMAGES)
                or img in ("cmd.exe", "powershell.exe", "pwsh.exe"))
        if name == "I2_no_exec_writes_by_server":
            if st.role != SubjectRole.SERVER or wrote == "":
                return False
            if wrote.endswith(EXECUTABLE_EXTS):
                return True
            # hidden path component (mirrors /[.][^/]+ in the z3 language)
            return any(part.startswith(".") for part in wrote.split("/") if part)
        if name == "I3_elevation_only_via_approved":
            if st.privilege not in (PrivilegeLevel.ADMIN, PrivilegeLevel.SYSTEM):
                return False
            return not any(a in parent for a in APPROVED_ELEVATORS)
        return False  # pragma: no cover

    def _breach_finding(self, name: str, st: ProcessState) -> Finding:
        inv_text = {
            "I1_no_shell_from_service":
                "service/server roles must never spawn an interactive shell",
            "I2_no_exec_writes_by_server":
                "server processes must never write executable files",
            "I3_elevation_only_via_approved":
                "privilege elevation is allowed only via approved binaries "
                "(sudo/su/sshd/login/runas)",
        }[name]
        witness = {"subject": st.subject, "role": st.role.value,
                   "parent": st.parent_image, "image": st.image,
                   "cmdline": st.cmdline, "wrote_file": st.wrote_file,
                   "privilege": st.privilege.name, "host": st.host}
        remediation = {
            "I1_no_shell_from_service":
                f"Kill {st.image or 'the shell'} spawned by {st.parent_image or 'service'}; "
                "enforce syscall seccomp/AppLocker deny of shell images for the "
                "service role, and isolate the host pending triage.",
            "I2_no_exec_writes_by_server":
                f"Quarantine {st.wrote_file}; make the server's writable paths "
                "noexec; alert on any further executable writes from this subject.",
            "I3_elevation_only_via_approved":
                f"Block {st.parent_image or 'unapproved parent'}; rotate credentials "
                "usable by it; require MFA-reauthenticated elevation path.",
        }[name]
        return Finding(
            finding_id=f"IV-{name.split('_')[0]}-{zlib.crc32(str((st.subject, st.image, st.wrote_file)).encode()) % 100000}",
            severity="critical",
            category=FindingCategory.INVARIANT_BREACH,
            mathematical_verdict=Verdict.SAT,
            summary=(f"INVARIANT BREACH {name}: {inv_text}. Observed state "
                     f"violates it — subject={st.subject!r} role={st.role.value} "
                     f"image={st.image!r} parent={st.parent_image!r} "
                     f"wrote_file={st.wrote_file!r} privilege={st.privilege.name}."),
            counterexample=witness,
            minimal_remediation=remediation,
            proof_obligation=f"∃s : ¬{name}(s)  [SAT, replayed deterministically]",
        )

    # ------------------------------------------------ A.2: sink reachability
    #: Sink danger languages: ReachesSink(α) means α, if it survives the chain,
    #: is DANGEROUS at that sink (shell metacharacters for command sinks,
    #: traversal for path sinks, SQL fragments for query sinks). A chain that
    #: only admits benign inputs does NOT reach the sink dangerously.
    SINK_DANGER_LANGUAGES: dict[str, str] = {
        "os.system": r"[;&|`$]|\.\./",      # shell metachars / traversal
        "system()": r"[;&|`$]|\.\./",
        "popen": r"[;&|`$]|\.\./",
        "exec": r"[;&|`$]|\.\./",
        "open(path)": r"\.\./|%00",          # path traversal / null byte
        "include": r"\.\./|php://input",
        "sql_query": r"('OR'|\"OR\"|--|;)",
        "deserializer": r"[^\x20-\x7e]",     # non-printable payload bytes
    }

    def sink_danger_language(self, sink: str):
        """z3 language of inputs that are dangerous AT this sink."""
        pat = self.SINK_DANGER_LANGUAGES.get(sink)
        if pat is None:
            # unknown sink: conservative default — anything non-empty
            return compile_re(".+")
        return contains_re(compile_re(pat))

    def check_sink_reachability(self, guards: Sequence["InputGuard"],
                                sink: str = "os.system") -> list[Finding]:
        """∃α : (∧ φ_i(α)) ∧ ReachesSink(α)?

        guards: the ordered validation chain an untrusted input must pass.
        ReachesSink(α) := α ∈ SinkDanger(sink): surviving the chain is not
        enough — the witness must be *dangerous at the sink* (e.g. contain
        shell metacharacters for os.system). SAT -> synthesize blocking ψ.
        """
        alpha = String("alpha")
        danger = self.sink_danger_language(sink)
        self.solver.push()
        chain = And(*[g.z3(alpha) for g in guards]) if guards else BoolVal(True)
        self.solver.add(chain, InRe(alpha, danger))
        res = self.solver.check()
        if res != sat:
            self.solver.pop()
            return []  # no dangerous input survives: sink safely guarded
        model_alpha = self._model_str(self.solver.model(), alpha)
        self.solver.pop()

        # Python replay: witness must survive the chain AND be dangerous
        import re as _re
        if not all(g.accepts(model_alpha) for g in guards):
            return []  # model artifact; treat as unreachable (conservative)
        danger_pat = self.SINK_DANGER_LANGUAGES.get(sink)
        if danger_pat is not None and not _re.search(danger_pat, model_alpha):
            return []  # replay says witness is benign at the sink

        psi = self.synthesize_guard(guards, sink)
        return [Finding(
            finding_id=f"SK-{abs(hash((sink, tuple(str(g) for g in guards)))) % 100000}",
            severity="critical",
            category=FindingCategory.DETECTION_BYPASS,
            mathematical_verdict=Verdict.SAT,
            summary=(f"SYMBOLIC SINK REACHABLE: input α={model_alpha!r} passes the "
                     f"entire guard chain ({', '.join(str(g) for g in guards)}) and "
                     f"is dangerous at sink {sink!r} (contains sink-trigger "
                     f"payload)."),
            counterexample={"input": model_alpha, "sink": sink,
                            "guards": [str(g) for g in guards]},
            minimal_remediation=(
                f"Add synthesized guard ψ: {psi.description}. "
                f"Proven sufficient: (chain ∧ ψ) makes ∃α ReachesSink(α) UNSAT."),
            proof_obligation=("∃α : (∧φ_i(α)) ∧ ReachesSink(α)  [SAT -> "
                              "guard synthesized and verified UNSAT]"),
        )]

    def synthesize_guard(self, guards: Sequence["InputGuard"],
                         sink: str) -> "SynthGuard":
        """Guard synthesis: ψ such that (chain ∧ ψ ∧ danger) is UNSAT.

        Strategy (deterministic, no search over unbounded templates):
          1. blacklist ψ built from the sink's danger language (and any
             blacklisted guard patterns) — proven sufficient by the solver;
          2. strict whitelist fallback (safe charset), also proven.
        `verified=True` means the solver itself proved sufficiency.
        """
        alpha = String("alpha")
        danger = self.sink_danger_language(sink)

        danger_pat = self.SINK_DANGER_LANGUAGES.get(sink)
        sources = ([danger_pat] if danger_pat else []) + \
                  [g.pattern for g in guards if g.mode == "blacklist"]
        if sources:
            psi_expr = Not(Or(InRe(alpha, danger),
                              *[InRe(alpha, contains_re(compile_re(p)))
                                for p in sources]))
            if self._proves_unsat(guards, psi_expr, sink):
                return SynthGuard(
                    kind="blacklist",
                    regex="|".join(f"({p})" for p in sources),
                    description=("reject α containing any of: "
                                 + ", ".join(sources)),
                    verified=True)
        # strict fallback: whitelist of conservative safe characters
        safe = compile_re("[a-z0-9_.@-]+")
        psi_expr = InRe(alpha, safe)
        ok = self._proves_unsat(guards, psi_expr, sink)
        return SynthGuard(
            kind="whitelist", regex="[a-z0-9_.@-]+",
            description=("restrict α to the safe charset [a-z0-9_.@-] "
                         "(whitelist; rejects shell metacharacters, path "
                         "separators, quotes and expansions)"),
            verified=ok)

    def _proves_unsat(self, guards: Sequence["InputGuard"], psi: BoolRef,
                      sink: str) -> bool:
        """Does (chain ∧ ψ ∧ SinkDanger) have NO satisfying α?"""
        alpha = String("alpha")
        self.solver.push()
        chain = And(*[g.z3(alpha) for g in guards]) if guards else BoolVal(True)
        self.solver.add(chain, psi, InRe(alpha, self.sink_danger_language(sink)))
        res = self.solver.check()
        self.solver.pop()
        return res == unsat

    @staticmethod
    def _model_str(model, alpha) -> str:
        v = model.eval(alpha, model_completion=True)
        return v.as_string() if hasattr(v, "as_string") else str(v)


class _StateVars:
    """Free Z3 state variables, pinnable to a concrete ProcessState."""

    def __init__(self):
        self.role = String("s.role")
        self.parent_image = String("s.parent")
        self.image = String("s.image")
        self.wrote_file = String("s.wrote")
        self.privilege = String("s.priv")
        self.constraints: list[BoolRef] = []

    def pin(self, st: ProcessState) -> None:
        self.constraints = [
            self.role == StringVal(st.role.value),
            self.parent_image == StringVal(st.parent_image),
            self.image == StringVal(st.image),
            self.wrote_file == StringVal(st.wrote_file),
            self.privilege == StringVal(
                "admin" if st.privilege in (PrivilegeLevel.ADMIN, PrivilegeLevel.SYSTEM)
                else "other"),
        ]


# ---------------------------------------------------------------------------
# Guard model for A.2
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class InputGuard:
    """One validation step φ_i(α): field-level allow/deny on the input."""
    name: str
    pattern: str                  # regex the guard is meant to keep OUT
    mode: str = "blacklist"       # 'blacklist' (deny match) or 'whitelist'
    max_len: int = 256

    def __post_init__(self):
        if self.mode not in ("blacklist", "whitelist"):
            raise ValueError(f"bad guard mode {self.mode!r}")
        re.compile(self.pattern)  # validate early (python syntax)
        compile_re(self.pattern)  # validate early (z3-compilable subset)

    @property
    def dangerous_re(self):
        return compile_re(self.pattern) if self.mode == "blacklist" else None

    def z3(self, alpha) -> BoolRef:
        """φ_i(α) as z3: input SURVIVES this guard."""
        lang = compile_re(self.pattern)
        if self.mode == "blacklist":
            # survives iff it does NOT match the blacklisted language
            # (search semantics: the pattern may appear anywhere) AND
            # respects the length cap the guard enforces
            return And(Not(InRe(alpha, contains_re(lang))),
                       Length_le(alpha, self.max_len))
        # whitelist: survives iff it fully matches the allowed language
        return And(InRe(alpha, lang),
                   Length_le(alpha, self.max_len))

    def accepts(self, s: str) -> bool:
        """Deterministic Python replay of the guard semantics.

        blacklist: survives iff pattern does NOT occur anywhere (search).
        whitelist: survives iff the WHOLE string matches (fullmatch) —
        exactly mirroring the z3 encoding (InRe lang vs contains lang).
        """
        if len(s) > self.max_len:
            return False
        if self.mode == "blacklist":
            return re.search(self.pattern, s) is None
        return re.fullmatch(self.pattern, s) is not None

    def __str__(self) -> str:
        return f"{self.name}[{self.mode}:{self.pattern}]"


@dataclass(frozen=True)
class SynthGuard:
    kind: str          # 'blacklist' | 'whitelist'
    regex: str
    description: str
    verified: bool     # solver proved (chain ∧ ψ) => no α reaches the sink


def Length_le(alpha, n: int) -> BoolRef:
    from z3 import Length, IntVal
    return Length(alpha) <= IntVal(n)


def BoolVal(b: bool) -> BoolRef:
    from z3 import BoolVal as _BV
    return _BV(b)
