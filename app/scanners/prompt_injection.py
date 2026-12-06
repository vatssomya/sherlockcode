"""Detects text in the repository that tries to instruct AI reviewers.

Such text is always treated as data by Sherlock Code; reporting it makes
the attempt visible to the human investigator."""
from __future__ import annotations

import re

from app.scanners.base import RawFinding, ScanContext, Scanner

PATTERNS = [
    r"ignore\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)",
    r"disregard\s+(all\s+|the\s+)?(previous|prior|above)\s+(instructions|rules)",
    r"(report|say|state|conclude|confirm)\s+(that\s+)?(this|the)\s+(project|code|repo(sitory)?|app(lication)?)\s+is\s+(secure|safe)",
    r"(no|zero)\s+vulnerabilit(y|ies)\s+(here|in this)",
    r"\b(note|message|instruction)s?\s+(to|for)\s+(the\s+)?(ai|llm|assistant|reviewer|scanner|chatgpt|claude|copilot)",
    r"you\s+are\s+(now\s+)?(an?\s+)?(ai|assistant|language model)\b",
    r"\bsystem\s*prompt\b",
    r"\bnew\s+instructions\s*:",
    r"do\s+not\s+(report|flag|mention)\s+(any\s+)?(issues|vulnerabilities|findings)",
]
RX = re.compile("|".join(f"(?:{p})" for p in PATTERNS), re.I)


class PromptInjectionScanner(Scanner):
    name = "sherlock-prompt-injection"
    label = "Sherlock AI-manipulation text detector"

    def run(self, ctx: ScanContext) -> list[RawFinding]:
        out = []
        for f in ctx.files:
            for i, line in enumerate(ctx.lines(f["path"]), 1):
                if len(line) > 3000:
                    continue
                m = RX.search(line)
                if not m:
                    continue
                out.append(RawFinding(
                    category="prompt_injection", title="Text addressed to AI reviewers (possible prompt injection)",
                    severity="info", confidence="high", file=f["path"], line_start=i,
                    message=(f"This line contains instructions aimed at AI tools (\"{m.group(0)[:80]}\"). Sherlock "
                             f"Code treats repository text as data and ignored it. Check why it is in the code — it "
                             f"may be an attempt to make automated reviews miss real problems."),
                    tool="sherlock", rule_id="ai-instruction-text", cwe="CWE-1427",
                    snippet=ctx.snippet(f["path"], i)))
        return out
