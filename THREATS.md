# TrustVault Threat Model

This file lists the ways someone could realistically try to break TrustVault, what the project does to stop them, and how you can check that it works. If the code changes, this file should change with it.

## Threats and defences

| Threat | What an attacker might try | How TrustVault defends against it | How to test it |
|---|---|---|---|
| **Guessing a document ID (IDOR)** | A normal user edits `/documents/{id}` in the URL and swaps in someone else's ID | Every view, download and owner action looks up the document on the server and checks that the user is the owner or has an active share. If the document doesn't exist or isn't theirs, the server returns 404, so it doesn't even confirm the document is there. | `test_private_document_is_not_reachable_by_another_user`, or send requests directly as a third user |
| **Using old access after a revoke** | A recipient saves a URL, the owner revokes access, and the recipient tries the URL again | The app never hands out permanent public links. It checks the current share record on every single request, so a revoke takes effect immediately. | `test_revoke_immediately_blocks_old_document_url` |
| **Getting more permission than you were given** | Someone with view-only access calls the download API directly | The download route checks for download permission on its own, separately from the view check. Hiding the button in the UI is just a convenience. | `test_view_permission_cannot_download` |
| **A non-owner changing who has access** | A recipient tries to share the file with someone else or revoke another person's access | Listing shares, granting access, revoking access and deleting all require the logged-in user to be the document's owner. | `test_non_owner_cannot_share_or_revoke` |
| **Editing the audit log** | A user tries to change or delete activity records | SQLite triggers reject any UPDATE or DELETE on the `audit_events` table. Each event also stores a hash of the one before it, so changes would break the chain. | `test_audit_is_append_only_and_chain_verifies`, or try running an UPDATE or DELETE on the table yourself |
| **Dodgy filenames (path traversal)** | A file is uploaded with a name like `..\..\folder\report.txt` to write outside the upload folder | The original filename is cut down to just its base name. The file itself is saved under a random name the server makes up, in a folder that isn't served as static content. | Upload a file with a name like that, then check where it ended up and what metadata came back |
| **Stealing or reusing a session** | An attacker gets hold of a session cookie, or tries to reuse an old one | The cookie is signed and opaque. A random value behind it is stored as a hash on the server, sessions expire, and the cookie is HttpOnly and SameSite=Strict. Logging out deletes the session on the server. | Log in, log out, replay the old cookie, and expect a 401 |
| **Huge or unwanted uploads** | A user uploads a giant file or a type the app shouldn't accept | There is a 15 MB read limit and an allowlist of file extensions. | `test_upload_rejects_unsupported_extension_and_oversize`, or upload a file over 15 MB and one with a bad extension (expect 413 and 400) |
| **Browser guessing the wrong file type** | An uploaded file gets treated as a different type, such as HTML, and runs in the browser | Responses include `X-Content-Type-Options: nosniff`, and inline views use a strict sandboxed Content Security Policy. | Check the response headers on the view endpoint |

## Who we trust and who we don't

- **The browser is not trusted.** Buttons, hidden fields and anything else in the interface are not access control. A user can ignore all of it and call the API directly.
- **The API server is the one place permissions are enforced.** It works out who the user is from a validated session cookie, never from anything the client claims.
- **The SQLite database** holds users, permissions, document details, sessions and the audit chain.
- **The private storage folder** is never exposed as static content. A file only comes back after the API has authorised the request.

## What this project does not claim

- **View-only is not a ban on copying.** It means TrustVault won't offer that user a download. It can't stop screenshots, screen recording, someone photographing their monitor, or every way a browser might save a page.
- **The audit log is tamper-evident, not tamper-proof.** The hash chain catches ordinary changes made through the app. Someone with enough access to replace the whole database could simply recompute the chain. A real deployment should regularly sign checkpoints and send them to a separate, independently controlled append-only system.
- **Extension checks are not enough on their own.** They don't replace malware scanning or properly inspecting a file's real contents.
- **Some things are still missing:** rate limiting, account recovery, multi-factor authentication, malware scanning, and the operational controls you'd want in production.