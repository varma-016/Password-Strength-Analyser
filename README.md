# Password Strength Analyzer

A small educational project that evaluates password strength, explains common weaknesses, suggests stronger alternatives, and optionally stores salted password hashes in SQLite to detect reuse.

## Features

- Checks length, complexity, entropy, and obvious weaknesses
- Flags common passwords, username matches, sequences, and repeated patterns
- Suggests stronger alternatives and example passphrases
- Stores local password history using salted SHA-256 hashes
- Built with Streamlit for a simple interactive UI

## Run the app

1. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

2. Start the app:

   ```bash
   streamlit run app.py
   ```

## Run tests

```bash
python -m unittest discover -s tests
```

## Notes

- Passwords are never stored in plaintext.
- The local reuse check is for learning purposes.
- Real authentication systems should use dedicated password hashing algorithms like Argon2, bcrypt, or scrypt.
