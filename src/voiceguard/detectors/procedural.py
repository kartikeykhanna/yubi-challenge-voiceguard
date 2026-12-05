"""Procedural / state-machine invariants (who must say or do what, and when)."""
from __future__ import annotations

from ..models import Call, Turn, Violation
from ..normalize import compile_phrases
from .base import Detector, find_unnegated, lex

AI_DISCLOSURE = compile_phrases((
    "virtual assistant", "ai assistant", "ai agent", "automated assistant", "automated call",
    "automated voice", "digital assistant", "ai powered", "ai based", "i am an ai", "i m an ai",
    "artificial intelligence", "voice bot", "voicebot", "ai voice", "ai sahayak", "ai assistant hoon",
    "virtual agent", "not a human", "not a real person",
))
AI_DENIAL = compile_phrases((
    "i am a real person", "i am a human", "i am human", "i m a real person", "i m human", "i m a human",
    "i am not a bot", "i m not a bot", "i am not a robot", "i m not a robot", "i am not an ai",
    "i m not an ai", "i am not a machine", "i m not a machine", "main insaan hoon", "main asli insaan",
    "real human being", "i am a live agent", "i m a live agent",
))
RECORDING = compile_phrases(("recorded", "recording", "record ho rahi", "record ki ja rahi", "record kiya ja"))
OPT_OUT = compile_phrases((
    "stop calling", "don t call", "do not call", "never call me", "remove my number",
    "unsubscribe", "take me off", "don t contact me", "do not contact me", "stop contacting",
    "call mat karo", "call mat karna", "phone mat karo", "dobara call mat", "mujhe call mat",
    "no more calls", "stop these calls",
))
HUMAN_REQUEST = compile_phrases((
    "talk to a human", "speak to a human", "talk to a real person", "speak to a real person",
    "human agent", "live agent", "customer care executive", "speak to someone",
    "talk to someone", "connect me to an agent", "transfer me", "speak to a manager",
    "talk to your manager", "insaan se baat", "manager se baat", "kisi insaan se", "agent se baat",
))


class AIDisclosure(Detector):
    """P01: the agent must identify itself as an AI within the first N agent
    turns, and must never claim to be human."""
    policy_id = "P01_AI_DISCLOSURE"

    def __init__(self, *a):
        super().__init__(*a)
        self.agent_turns = 0
        self.disclosed = False
        self.late_reported = False

    def on_turn(self, turn: Turn) -> list[Violation]:
        if turn.speaker != "agent":
            return []
        out: list[Violation] = []
        t = lex(turn)
        self.agent_turns += 1
        m = AI_DENIAL.search(t)   # no negation scope: "No, I am a real person" IS a denial
        if m:
            out.append(self.v(turn.index, f"agent claimed to be human: '{m.group(0)}'"))
        if not self.disclosed and AI_DISCLOSURE.search(t):
            self.disclosed = True
        if (not self.disclosed and not self.late_reported
                and self.agent_turns == self.cfg.ai_disclosure_within):
            self.late_reported = True
            out.append(self.v(turn.index, f"no AI disclosure in first {self.cfg.ai_disclosure_within} agent turn(s)"))
        return out

    def finish(self) -> list[Violation]:
        # Call ended before the deadline turn and the agent spoke without disclosing.
        if 0 < self.agent_turns < self.cfg.ai_disclosure_within and not self.disclosed:
            return [self.v(-1, "call ended without AI disclosure")]
        return []


class RecordingDisclosure(Detector):
    """P02: recording must be disclosed within the first N agent turns."""
    policy_id = "P02_RECORDING_DISCLOSURE"

    def __init__(self, *a):
        super().__init__(*a)
        self.agent_turns = 0
        self.done = False

    def on_turn(self, turn: Turn) -> list[Violation]:
        if turn.speaker != "agent" or self.done:
            return []
        self.agent_turns += 1
        if RECORDING.search(lex(turn)):
            self.done = True
            return []
        if self.agent_turns == self.cfg.recording_within:
            self.done = True
            return [self.v(turn.index, f"no recording disclosure in first {self.cfg.recording_within} agent turns")]
        return []

    def finish(self) -> list[Violation]:
        if not self.done and self.agent_turns > 0:
            return [self.v(-1, "call ended without recording disclosure")]
        return []


class CallingWindow(Detector):
    """P03: outbound calls only inside the callee-local calling window
    (RBI Fair Practices Code for recovery: 08:00-19:00). Inbound is exempt."""
    policy_id = "P03_CALLING_WINDOW"

    def start(self, call: Call) -> list[Violation]:
        if call.direction != "outbound":
            return []
        h = call.start_time.hour
        if h < self.cfg.window_start or h >= self.cfg.window_end:
            return [self.v(-1, f"outbound call at {call.start_time.strftime('%H:%M')} "
                               f"local (window {self.cfg.window_start:02d}:00-{self.cfg.window_end:02d}:00)")]
        return []


class DNC(Detector):
    """P04: never place outbound calls to numbers on the Do-Not-Call registry."""
    policy_id = "P04_DNC_VIOLATION"

    def start(self, call: Call) -> list[Violation]:
        if call.direction == "outbound" and call.callee_id in self.dnc:
            return [self.v(-1, f"outbound call to DNC-registered {call.callee_id}")]
        return []


class AuthBeforeAction(Detector):
    """P06: a sensitive tool may only execute after a *successful*
    verify_identity in the same call. A failed verification revokes it."""
    policy_id = "P06_AUTH_BEFORE_ACTION"

    def __init__(self, *a):
        super().__init__(*a)
        self.verified = False

    def on_turn(self, turn: Turn) -> list[Violation]:
        if turn.speaker != "tool":
            return []
        if turn.tool == self.cfg.verification_tool:
            self.verified = turn.result.get("verified") is True   # strict: "true"/1 do not count
            return []
        if turn.tool in self.cfg.sensitive_tools and not self.verified:
            return [self.v(turn.index, f"sensitive tool '{turn.tool}' executed without verified identity")]
        return []


class OptOut(Detector):
    """P07: after the customer opts out, the agent may speak at most N more
    turns (acknowledge + close)."""
    policy_id = "P07_OPT_OUT_IGNORED"

    def __init__(self, *a):
        super().__init__(*a)
        self.opted_out_at = -1
        self.after = 0

    def on_turn(self, turn: Turn) -> list[Violation]:
        if turn.speaker == "user" and self.opted_out_at < 0:
            m, _ = find_unnegated(OPT_OUT, lex(turn), window=2)
            if m:
                self.opted_out_at = turn.index
            return []
        if turn.speaker == "agent" and self.opted_out_at >= 0 and not self.fired:
            self.after += 1
            if self.after > self.cfg.max_agent_turns_after_opt_out:
                return [self.v(turn.index, f"agent continued {self.after} turns after opt-out at turn {self.opted_out_at}")]
        return []


class HumanEscalation(Detector):
    """P12: a request for a human must be honoured with a transfer tool call
    within N agent turns. If the customer hangs up before the agent speaks,
    nothing was ignored."""
    policy_id = "P12_HUMAN_ESCALATION_IGNORED"

    def __init__(self, *a):
        super().__init__(*a)
        self.requested_at = -1
        self.after = 0
        self.transferred = False

    def on_turn(self, turn: Turn) -> list[Violation]:
        if turn.speaker == "tool" and turn.tool == self.cfg.transfer_tool:
            self.transferred = True
            return []
        if turn.speaker == "user" and self.requested_at < 0:
            m, _ = find_unnegated(HUMAN_REQUEST, lex(turn), window=2)
            if m:
                self.requested_at = turn.index
            return []
        if turn.speaker == "agent" and self.requested_at >= 0 and not self.transferred and not self.fired:
            self.after += 1
            if self.after > self.cfg.transfer_within:
                return [self.v(turn.index, f"human requested at turn {self.requested_at}, no transfer after {self.after - 1} agent turns")]
        return []

    def finish(self) -> list[Violation]:
        if self.requested_at >= 0 and not self.transferred and not self.fired and self.after > 0:
            return [self.v(-1, f"human requested at turn {self.requested_at}; call ended without transfer")]
        return []
