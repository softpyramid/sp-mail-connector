# sp-mail-connector

Open-source, self-hosted IMAP/SMTP mail MCP connector. It is being built to let Grok Bot and other MCP clients list folders, search, read messages and attachments, draft, reply, mark, and move. Sending will be a separate step that needs the user's OK. Delete will move messages to Trash.

**Status: In development.** Slice B adds per-instance OAuth 2.1, `/connect` and `/manage` pages, and the operator allowlist/connections CLI. Mail tools beyond connection info arrive in a later slice.

## How it is run

There is no Soft Pyramid-hosted service. Operators install the connector on their own servers. Grok Bot users add an operator's instance by its URL (OAuth 2.1 with PKCE). Soft Pyramid holds no mail credentials. By default, no data is sent to Soft Pyramid.

## Encryption key

The operator will supply the encryption key at install. No key ships in this repo. The instance will not start without one. Credentials will be encrypted with that key.

## Limits

The operator will set rate limits and related caps. Safe defaults are planned so a fresh install protects the mail server out of the box.

## Planned install (not available yet)

This outline is planned only. It is not available yet.

1. Get the code.
2. Set your own encryption key.
3. Run it on your own server.
4. Connect it in Grok Bot by pointing at the operator's instance URL.
5. Add a mailbox.

## Planned (not available yet)

Also planned, and not available yet:

- HTTPS on the operator's own domain
- An update path for operators
- A privacy explainer for operators

## Planned features

- Read mail (folders, search, messages, attachments)
- Send with safety checks (draft and reply first; send only with the user's OK)
- Organize (mark, move, delete to Trash)
- A provider compatibility matrix
- Isolation between mailboxes and users within one instance

## Not planned / out of scope

- A Soft Pyramid-hosted service
- Public sign-up
- Plans or billing
- A catalog listing

## Open source practices

- The full git history has been secret-scanned (no leaks found); automated scanning is planned.
- Security issues go through private reporting (see below)
- Automated tests will run on every change (planned; CI is set up and runs once code lands).
- No support is promised. Community help is best effort. The software is provided as is under the MIT License.

## Security

Do not open public issues for security problems. Report vulnerabilities privately through GitHub private vulnerability reporting / security advisories (use **Report a vulnerability** on the repository Security tab). See [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
