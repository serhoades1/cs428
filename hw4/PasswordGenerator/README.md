# Password Generator (NordPass replica) - CS 428/528 Project 4

Tye Morris and Stephen Rhoades

A secure password / passphrase generator and encrypted vault modeled on NordPass. The
Python backend does all generation with a cryptographically secure RNG (`secrets`); the
browser frontend collects options and shows the result with a live strength meter.
Generated passwords can be saved to a vault that is encrypted at rest (PBKDF2 + AES)
behind a master password, with optional device-biometric unlock.

## Run it
```
pip install -r requirements.txt
python app.py
```
Then open http://localhost:5000 in a browser. Use the same local address each time
you use biometric login.

## Verify the randomness
```
python verify_randomness.py
```
Prints the randomness source, a chi-square uniformity test, and an unpredictability check.

## Files
- `app.py` - Flask backend; serves the page and the generate, passphrase, vault, and WebAuthn endpoints.
- `generator.py` - core generation logic (secrets, character pool, secure shuffle, entropy).
- `vault.py` - secure storage (PBKDF2-HMAC-SHA256 key derivation + AES/Fernet encryption).
- `static/index.html`, `static/app.js` - the active user interface and frontend logic.
- `words.txt` - 618-word list for passphrase mode.
- `verify_randomness.py` - team randomness verification.

## Vault
Saved passwords are stored in `vault.json`, encrypted with a key derived from your
master password. The master password is never stored in plaintext. If biometric
login is linked to the vault, `biometric.json` stores the device credential's
public key and a master password encrypted by a key derived from the authenticator's
WebAuthn PRF output. Face data is not collected or stored by this app.

Select **Set up Face ID / device biometrics** to enroll without entering the master
password. The **Unlock with Face ID** button also enrolls a device if needed and
starts biometric authentication. On the first unlock, Face ID is checked before
the master password is verified once to link the existing encrypted vault; if it
wasn't already entered, enter it after Face ID and choose **Finish Face ID unlock**.
Subsequent Face ID unlocks need no master password. **Lock vault** clears the
displayed entries so they can be unlocked again with Face ID or the master
password. The browser requests a platform authenticator and requires user
verification. On supported Apple devices, the
operating system can use Face ID; other platforms may use their own biometric or
device verification. Biometric unlock requires a browser and authenticator
supporting WebAuthn PRF.

The older `src/app.ts` file is not used by the current page; run the app with the
checked-in `static/app.js` frontend.
