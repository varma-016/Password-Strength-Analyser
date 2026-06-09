from __future__ import annotations

from dataclasses import dataclass, field
import math
import random
import re
import string
from typing import Iterable, Sequence

COMMON_PASSWORDS = {
    "password",
    "123456",
    "123456789",
    "qwerty",
    "admin",
    "welcome",
    "letmein",
    "iloveyou",
    "monkey",
    "dragon",
    "football",
    "abc123",
}

COMMON_PATTERNS = [
    "1234",
    "4321",
    "qwerty",
    "asdf",
    "zxcv",
    "password",
    "1111",
    "0000",
]


@dataclass(slots=True)
class PasswordReport:
    score: int
    entropy_bits: float
    findings: list[str] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)
    strengthened_examples: list[str] = field(default_factory=list)
    reuse_detected: bool = False


class PasswordAnalyzer:
    def analyze(
        self,
        password: str,
        *,
        username: str | None = None,
    ) -> PasswordReport:
        findings: list[str] = []
        suggestions: list[str] = []
        score = 100

        if not password:
            return PasswordReport(
                score=0,
                entropy_bits=0.0,
                findings=["Password is empty."],
                suggestions=["Enter a password with at least 14 characters.", "Use a password manager to generate one."],
                strengthened_examples=self.generate_examples(),
            )

        length = len(password)
        if length < 8:
            score -= 30
            findings.append("Password is too short for modern standards.")
            suggestions.append("Increase the length to at least 14 characters.")
        elif length < 12:
            score -= 16
            findings.append("Password length is acceptable but still short.")
            suggestions.append("Extend it with a few more unrelated words or symbols.")
        else:
            findings.append("Password length is strong.")

        character_sets = self._character_sets(password)
        if len(character_sets) >= 4:
            findings.append("Uses uppercase, lowercase, numbers, and symbols.")
        elif len(character_sets) == 3:
            score -= 8
            findings.append("Missing one major character class.")
            suggestions.append("Add a missing class such as symbols or uppercase letters.")
        elif len(character_sets) == 2:
            score -= 18
            findings.append("Uses only two character classes.")
            suggestions.append("Mix at least three character classes or switch to a passphrase.")
        else:
            score -= 28
            findings.append("Uses a very limited character set.")
            suggestions.append("Avoid passwords made of only one kind of character.")

        entropy_bits = self._estimate_entropy(password, character_sets)

        normalized = password.lower()
        if normalized in COMMON_PASSWORDS:
            score -= 50
            findings.append("Password is on a common-password list.")
            suggestions.append("Replace it with something random and unpredictable.")

        if username:
            lowered_username = username.lower()
            if lowered_username and lowered_username in normalized:
                score -= 20
                findings.append("Contains the username or account label.")
                suggestions.append("Remove personal identifiers from the password.")

        if self._contains_sequence(normalized):
            score -= 15
            findings.append("Contains a predictable sequence or keyboard pattern.")
            suggestions.append("Avoid sequences like 1234, qwerty, or repeated blocks.")

        repeat_penalty = self._repeat_penalty(password)
        if repeat_penalty:
            score -= repeat_penalty
            findings.append("Contains repeated characters or repeated chunks.")
            suggestions.append("Break up repeated patterns with unrelated characters.")

        if self._looks_like_passphrase(password):
            score += 8
            findings.append("Looks like a passphrase rather than a simple password.")
            suggestions.append("Keep the passphrase long and random, with unrelated words.")

        score = max(0, min(100, score))
        if score >= 80:
            suggestions.append("Keep this password unique and store it in a password manager.")
        elif score >= 50:
            suggestions.append("Add more length and randomness to improve resilience.")
        else:
            suggestions.append("Generate a new password instead of modifying this one." )

        if not findings:
            findings.append("No obvious weaknesses found.")

        return PasswordReport(
            score=score,
            entropy_bits=entropy_bits,
            findings=findings,
            suggestions=self._dedupe_ordered(suggestions),
            strengthened_examples=self.generate_examples(),
            reuse_detected=False,
        )

    def generate_examples(self, count: int = 3) -> list[str]:
        word_pool = [
            "amber",
            "orbit",
            "tunnel",
            "echo",
            "forest",
            "lunar",
            "vector",
            "harbor",
            "copper",
            "daisy",
        ]
        examples: list[str] = []
        rng = random.SystemRandom()
        for _ in range(count):
            words = rng.sample(word_pool, 4)
            suffix = "".join(rng.choice(string.ascii_letters + string.digits + "!@#$%") for _ in range(4))
            examples.append("-".join(words).title() + suffix)
        return examples

    def _character_sets(self, password: str) -> set[str]:
        sets: set[str] = set()
        if any(char.islower() for char in password):
            sets.add("lower")
        if any(char.isupper() for char in password):
            sets.add("upper")
        if any(char.isdigit() for char in password):
            sets.add("digit")
        if any(char in string.punctuation for char in password):
            sets.add("symbol")
        if any(char.isspace() for char in password):
            sets.add("space")
        return sets

    def _estimate_entropy(self, password: str, character_sets: set[str]) -> float:
        alphabet = 0
        if "lower" in character_sets:
            alphabet += 26
        if "upper" in character_sets:
            alphabet += 26
        if "digit" in character_sets:
            alphabet += 10
        if "symbol" in character_sets:
            alphabet += len(string.punctuation)
        if "space" in character_sets:
            alphabet += 1
        if alphabet == 0:
            alphabet = 1
        return len(password) * math.log2(alphabet)

    def _contains_sequence(self, password: str) -> bool:
        for pattern in COMMON_PATTERNS:
            if pattern in password:
                return True
        for index in range(len(password) - 2):
            first = ord(password[index])
            second = ord(password[index + 1])
            third = ord(password[index + 2])
            if second == first + 1 and third == second + 1:
                return True
            if second == first - 1 and third == second - 1:
                return True
        return False

    def _repeat_penalty(self, password: str) -> int:
        if re.fullmatch(r"(.)\1+", password):
            return 25
        for chunk_size in range(1, max(2, len(password) // 2 + 1)):
            if len(password) % chunk_size != 0:
                continue
            chunk = password[:chunk_size]
            if chunk * (len(password) // chunk_size) == password and len(password) > chunk_size:
                return 20
        return 0

    def _looks_like_passphrase(self, password: str) -> bool:
        words = re.findall(r"[A-Za-z]{4,}", password)
        return len(words) >= 3 and len(password) >= 16

    def _dedupe_ordered(self, values: Iterable[str]) -> list[str]:
        seen: set[str] = set()
        result: list[str] = []
        for value in values:
            if value not in seen:
                seen.add(value)
                result.append(value)
        return result
