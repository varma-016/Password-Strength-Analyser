from __future__ import annotations

import streamlit as st

from password_analyzer import PasswordAnalyzer
from password_store import PasswordStore


st.set_page_config(
    page_title="Password Strength Analyzer",
    page_icon="🔐",
    layout="wide",
)

st.markdown(
    """
    <style>
    :root {
        --bg: #081120;
        --panel: #111b2f;
        --panel-2: #15213a;
        --text: #f4f7fb;
        --muted: #a9b4cc;
        --accent: #46d9a7;
        --accent-2: #78a6ff;
        --danger: #ff6b6b;
        --warning: #ffd166;
    }
    .stApp {
        background:
            radial-gradient(circle at top left, rgba(70, 217, 167, 0.16), transparent 32%),
            radial-gradient(circle at top right, rgba(120, 166, 255, 0.16), transparent 28%),
            linear-gradient(180deg, #09101d 0%, #0d1628 100%);
        color: var(--text);
    }
    .hero {
        background: linear-gradient(135deg, rgba(17, 27, 47, 0.94), rgba(21, 33, 58, 0.84));
        border: 1px solid rgba(255, 255, 255, 0.08);
        border-radius: 24px;
        padding: 2rem;
        box-shadow: 0 18px 60px rgba(0, 0, 0, 0.28);
    }
    .metric-card {
        background: rgba(17, 27, 47, 0.92);
        border: 1px solid rgba(255, 255, 255, 0.08);
        border-radius: 18px;
        padding: 1rem 1.1rem;
        height: 100%;
    }
    .metric-title {
        color: var(--muted);
        font-size: 0.82rem;
        text-transform: uppercase;
        letter-spacing: 0.08em;
        margin-bottom: 0.35rem;
    }
    .metric-value {
        color: var(--text);
        font-size: 1.6rem;
        font-weight: 700;
    }
    .soft-panel {
        background: rgba(21, 33, 58, 0.82);
        border: 1px solid rgba(255, 255, 255, 0.08);
        border-radius: 20px;
        padding: 1.15rem;
    }
    .stTextInput input, .stNumberInput input, .stTextArea textarea {
        background: rgba(7, 15, 29, 0.92) !important;
        color: var(--text) !important;
        border: 1px solid rgba(255, 255, 255, 0.10) !important;
        border-radius: 12px !important;
    }
    .stButton>button {
        background: linear-gradient(135deg, var(--accent), var(--accent-2));
        color: #04111b;
        border: 0;
        border-radius: 999px;
        padding: 0.75rem 1.15rem;
        font-weight: 700;
    }
    .hint {
        color: var(--muted);
        font-size: 0.92rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

analyzer = PasswordAnalyzer()
store = PasswordStore()

st.markdown(
    """
    <div class="hero">
        <h1 style="margin:0 0 0.5rem 0; color: #f4f7fb;">Password Strength Analyzer</h1>
        <p style="margin:0; color: #a9b4cc; max-width: 62rem;">
            Evaluate password length, complexity, uniqueness, and reuse risk. The tool also suggests stronger alternatives
            and can store salted hashes locally to prevent old password reuse.
        </p>
    </div>
    """,
    unsafe_allow_html=True,
)

st.write("")
left, right = st.columns([1.05, 0.95], gap="large")

with left:
    st.markdown('<div class="soft-panel">', unsafe_allow_html=True)
    username = st.text_input("Username or account label", placeholder="e.g. alex.chen")
    password = st.text_input("Enter password to analyze", type="password", placeholder="Type a password")
    check_history = st.checkbox("Check against saved password history", value=True)
    save_to_history = st.checkbox("Save this password to local history after analysis", value=False)
    st.caption("Stored passwords are hashed with a random salt; plaintext passwords are never written to disk.")
    st.markdown('</div>', unsafe_allow_html=True)

    if st.button("Analyze password", use_container_width=True):
        report = analyzer.analyze(password, username=username)
        reuse_detected = bool(check_history and username and store.has_password(username, password))
        report.reuse_detected = reuse_detected

        score = report.score
        if score >= 80:
            score_label = "Strong"
            color = "#46d9a7"
        elif score >= 50:
            score_label = "Moderate"
            color = "#ffd166"
        else:
            score_label = "Weak"
            color = "#ff6b6b"

        metric_cols = st.columns(3)
        metric_cols[0].markdown(
            f'<div class="metric-card"><div class="metric-title">Score</div><div class="metric-value" style="color:{color};">{score}/100</div></div>',
            unsafe_allow_html=True,
        )
        metric_cols[1].markdown(
            f'<div class="metric-card"><div class="metric-title">Verdict</div><div class="metric-value">{score_label}</div></div>',
            unsafe_allow_html=True,
        )
        metric_cols[2].markdown(
            f'<div class="metric-card"><div class="metric-title">Entropy</div><div class="metric-value">{report.entropy_bits:.1f} bits</div></div>',
            unsafe_allow_html=True,
        )

        st.write("")
        st.markdown('<div class="soft-panel">', unsafe_allow_html=True)
        st.subheader("Findings")
        for finding in report.findings:
            st.write(f"- {finding}")

        if report.reuse_detected:
            st.error("This password matches a previously stored password for this account.")
        elif check_history and username and store.has_password(username, password):
            st.error("This password is already present in local history for this account.")
        else:
            st.success("No local reuse match detected.")
        st.markdown('</div>', unsafe_allow_html=True)

        st.write("")
        st.markdown('<div class="soft-panel">', unsafe_allow_html=True)
        st.subheader("Suggestions")
        for suggestion in report.suggestions:
            st.write(f"- {suggestion}")

        if report.strengthened_examples:
            st.write("Example stronger alternatives:")
            for example in report.strengthened_examples:
                st.code(example, language="text")
        st.markdown('</div>', unsafe_allow_html=True)

        if save_to_history and username:
            store.add_password(username, password)
            st.success("Saved to local history.")

with right:
    st.markdown('<div class="soft-panel">', unsafe_allow_html=True)
    st.subheader("How scoring works")
    st.markdown(
        """
        - Length adds more points as the password gets longer.
        - Mixed character sets improve complexity.
        - Repeated patterns, dictionary words, and personal-data hints lower the score.
        - The analyzer prefers passphrases with uncommon words and randomized symbols.
        """
    )
    st.subheader("Cryptography note")
    st.markdown(
        """
        This project uses salted SHA-256 hashes for local reuse prevention. That is suitable for demonstrating
        basic cryptographic ideas, but real authentication systems should use dedicated password hashing algorithms
        such as Argon2, bcrypt, or scrypt.
        """
    )
    st.subheader("Quick tips")
    st.markdown(
        """
        - Use at least 14 characters.
        - Prefer a passphrase with unrelated words.
        - Avoid reused passwords, names, dates, and keyboard patterns.
        - Let a password manager generate and store the strongest option.
        """
    )
    st.markdown('</div>', unsafe_allow_html=True)
