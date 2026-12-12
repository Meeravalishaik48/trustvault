# AI Assistance Log

This is where I keep track of how AI helped with this project: what I asked, what it gave me, what was wrong with it, and what I did about it. I'm trying to keep it honest. AI-generated code is not "verified" just because it exists, so I only tick a box below after I've actually run the check myself.

## How the project started

**What I wanted:** A secure document-sharing app that matches the TrustVault problem statement. That means accounts, private uploads, view or download sharing, permissions enforced on the server, access that stops the moment it's revoked, owner-only management, a full audit trail, and an audit history that can't be quietly edited.

**Choices made for the starter:**
- FastAPI and SQLite, so setup on a normal laptop stays simple.
- Uploaded files kept in a private local folder, never served as static content.
- A plain HTML, CSS and JavaScript frontend, with no build step.
- Permission checks on every protected route, plus automated tests for the five security goals (G1 to G5).

The starter code was generated with AI help, so I'm treating all of it as code I still need to read, run and understand.

## Checks I still need to do

I'll tick these off only once I've done them and written down what happened.

- [ ] Install the dependencies in a clean virtual environment.
- [x] Run `pytest -q` and record the real result. Result: 6 passed in 5.67s (2026-12-12).
- [ ] **G1:** Log in as a third account and try someone else's document ID, both in the browser and with direct API calls.
- [ ] **G2:** Revoke a share, then try a URL that worked before the revoke.
- [ ] **G3:** Call the download endpoint directly as a view-only user and confirm it returns 403.
- [ ] **G4:** Try to share, revoke and delete as someone who isn't the owner.
- [ ] **G5:** Try a direct SQL UPDATE and DELETE on `audit_events`, then run the chain verification.
- [ ] Read through the code and make sure I can explain every security check.

## Corrections and lessons learned

### 2026-12-11: Form reset crashed after register and login
- **What I asked:** I reported that the page showed "Cannot read properties of null" after I created an account.
- **What the AI suggested:** It first checked that the element IDs in `app.js` matched `index.html` (they did) and tested the backend with a test client (it worked fine). It then traced the error to the form submit handler in `app.js`.
- **What was wrong:** The handler called `e.currentTarget.reset()` after an `await`. By then the browser has finished dispatching the event, so `e.currentTarget` is `null`. The account was actually created, but the UI threw an error before it could switch tabs or open the dashboard.
- **What I changed:** I saved the form in a variable (`const form = e.currentTarget;`) at the start of the handler and used `form` everywhere after the `await`.
- **How I tested it:** Hard-refreshed the page, logged in with the account I'd already created, and confirmed the dashboard opened and the app worked normally.

<!-- Add new entries below using this format:

### YYYY-MM-DD: Short description
- **What I asked:**
- **What the AI suggested:**
- **What was wrong, missing or risky:**
- **What I changed:**
- **How I tested it:**

-->