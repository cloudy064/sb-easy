# Encrypted archives and private preference sync

This is the manual encrypted archive/backup protocol. Automatic managed-device
configuration uses [server-owned defaults and device patches](config-sync.md);
the opaque archive is not a second configuration authority.

The password stays on the client. The center stores an opaque encrypted archive
owned by the authenticated panel account. Managed-agent credentials are never
accepted as panel-account authorization.

## Version 1 envelope

```json
{"format":"sb-easy.preferences","version":1,"kdf":"pbkdf2-sha256","iterations":600000,"salt":"<base64>","nonce":"<base64>","ciphertext":"<base64>"}
```

- Exactly these seven fields; unknown versions, algorithms and extra fields are rejected.
- PBKDF2-HMAC-SHA256, 600,000 iterations, a fresh random 16-byte salt, 32-byte derived key.
- The password is UTF-8, without normalization or a trailing NUL, 12–1024 bytes.
- AES-256-GCM, a fresh random 12-byte nonce, a 16-byte authentication tag.
- Additional authenticated data is the exact UTF-8 string `sb-easy/preferences/v1`.
- `ciphertext` contains encrypted bytes followed by the tag. Binary fields use canonical padded standard Base64, without whitespace.
- The entire serialized envelope must fit in 1 MiB. Clients reserve room for Base64 and metadata before encrypting. Parameters are validated before running the KDF.
- [The public interoperability vector](../testdata/preferences-v1.json) includes a Unicode password. Its fixed salt and nonce are for tests only.

The decrypted preferences document is:

```json
{"format":"sb-easy.preferences.payload","version":1,"platform":"web","preferences":{"locale":"en","theme":"dark"}}
```

Platform payloads are explicitly versioned and allowlisted. The web payload carries
only locale and theme. Native clients carry local subscription and general routing
preferences; enrollment credentials, WireGuard private keys, local app/process
rules, VPN enablement, capture/MITM state and CA material are excluded. Subscription
URLs and cached proxy credentials remain inside the encrypted payload. An import
must preview changes and preserve the destination's device-specific state.

Each platform imports its own full payload. Windows and Android also accept an
explicit cross-platform file using the common subset described below. The web
payload and the platform-specific cloud slots keep their existing formats.

Administrative full backups use the same algorithm with `format: "sb-easy.backup"`
and AAD `sb-easy/backup/v1`. Their plaintext is the existing backup JSON and may
contain server credentials. They are separate from preference roaming, require an
administrator, and are never stored in the preference-sync table. The web UI
performs encryption and decryption locally and previews restoration before apply.

## Transfer between Windows and Android

1. On the source, open encrypted preferences and enter an archive password.
   Choose **跨端加密导出**. Windows places it under **与 Android 互传**.
   Clear **包含固定域名组和首次导入的默认节点** to transfer subscriptions only.
2. Transfer `sb-easy-portable-preferences.json` privately and send the password
   separately. The archive includes subscription URLs and cached proxy credentials.
3. On the destination, use independent mode. Stop the Android VPN before importing.
   Choose **选择加密文件** and **解密并预览**. Check the proposed additions and
   select **确认新增**. Import only files from a trusted device. Check routing before
   connecting. A running Windows connection may restart when the settings apply.

This is a one-time additive import. There is no automatic cross-device overwrite.
It preserves existing subscriptions, defaults, health policies, registration,
managed settings, local process and app rules. Reimporting the same subscription
or colliding with a domain group fails before any write. To resolve a domain
conflict, export only subscriptions from the source. Changes on the destination
after preview require a fresh preview.

### Common payload

The encrypted envelope uses the version 1 parameters above. The plaintext has
`platform` set to `portable` and these three fields in `preferences`.

| Field | Scope |
| --- | --- |
| `local_subscriptions` | 1–16 local snapshots or HTTPS subscriptions. Entries contain `id` (lowercase UUID), `name`, `url` (empty for snapshots), `nodes` and `refresh_interval_minutes`. Each subscription contains 1–256 cached nodes. |
| `default_node` | Fixed local node for an empty destination, or an empty string. An empty destination without a fixed choice starts with the first node. Existing default choices stay in place. |
| `groups` | Up to 32 local groups. Each carries only `id`, `label`, `domains` and `node`. Only domain rules assigned to a fixed subscription node travel. Automatic, inherited, direct, managed and application-only groups are excluded. Mixed groups transfer their domains only. |

Cached nodes can include `_sb_node_dns` with the selected `resolver` and an
ordered list of direct DNS `servers` needed to reach it. Both platforms
validate this optional metadata on import and expand it into standard
sing-box fields at runtime. See [node DNS](node-dns.md) for limits and
migration of older caches.

The portable reference is `local-<full subscription UUID>/<original node tag>`.
Only nodes in the same archive qualify. Android maps references to its internal
short prefix after checking the first 12 UUID characters for collisions. Group
IDs use `custom-` followed by 1–41 lowercase letters, digits or hyphens. Android
adds this prefix to its own exported group IDs when needed. Imported groups do
not enable implicit app rules. Both clients validate the combined configuration
before confirming. Destination limits on names, supported node options, domain
overlap and total node counts still apply. The common plaintext limit is 640 KiB.

The [shared encrypted test vector](../testdata/preferences-portable-v1.json) is
read by Android's `PreferencesTest` and the native Windows
`windows_preferences_transfer` test. The password, salt and nonce in the vector
are public and only for tests.

## Foreground automatic transfer

Windows 0.11.0 and Android 1.7.0 add an opt-in workflow for independent devices.
Sign in to the same panel account on both devices. Pick **发送** on the source
and **接收** on the other device. Use the same separate archive passphrase. Keep
both preference pages open in the foreground for periodic checks, about every
30 seconds. Android must disconnect its VPN before importing. Stop the session
when done. The encrypted snapshot remains available when the source leaves, so
devices can also take turns. The session passphrase is kept in memory only.

The fixed account slot `portable-personal-v1` carries one complete encrypted
`portable` snapshot. It is independent of the full platform backups and does
not use the agent enrollment token. Start with one sender. Replacing an existing
different snapshot requires review. The sender compares local contents before
encrypting, so random salts never cause unchanged data to be uploaded repeatedly.
A concurrent writer, changed revision or deletion interrupts an active sender.
Refresh and review before restarting.

The receiver previews the first addition and new domain groups. It can optionally
accept subsequent subscription additions during the authorized session. It skips
identical records from earlier snapshots. A conflicting record stops the merge.
Local changes, deletions and managed settings never propagate as automatic
overwrites on the receiver. Use manual resolution for a changed subscription
or a removed group. The separate file import still rejects duplicates.

## HTTP contract

All paths are relative to the panel origin and require a registered Bearer session.
Any role can manage its own preferences; no account can address another account's
slot. Slot names contain 1–64 ASCII letters, digits, `_` or `-`. Clients currently
use `web-personal`, `android-personal`, `windows-personal`, `portable-personal-v1` and
`web-rollout-v1`.

- `GET /api/auth/preferences/{slot}` returns `{revision,updated_at,envelope}` and
  `ETag: "<revision>"`; an unused slot returns 404.
- `PUT` to the same path sends the envelope directly. `If-Match: "0"` creates an
  unused slot. Updates require the revision obtained from GET. Success returns
  the new snapshot, with its incremented revision.
- `DELETE` requires the same conditional header. It creates a tombstone and
  increments the revision. GET then returns `{revision,updated_at,envelope:null,
  deleted:true}`. Re-creation requires that revision, never 0.
- A stale revision returns 409 without changing stored data. Clients must fetch
  and review the remote snapshot; they must not silently retry with its revision.
- Tombstones prevent a delayed client from overwriting a deleted/re-created slot
  using an older matching revision. Revisions do not reset.
- Limits are 16 slots and 8 MiB of ciphertext JSON per account, including tombstone
  slots. Responses use `Cache-Control: no-store`. Deleting an account removes its
  snapshots through the foreign key.

Password login is `POST /api/auth/login`. If it returns `mfa_required` and a
`challenge`, retain the HttpOnly `sb_auth_flow` cookie and submit the challenge and
an authenticator/recovery code to `POST /api/auth/login/mfa`. The returned panel
session is distinct from managed enrollment tokens. Logout revokes that session
on the server. Passphrases are never persisted for automatic synchronization.

Windows 0.11.1 and Android 1.7.1 also accept an explicit HTTP center address
such as `http://192.0.2.1:51821`. Confirm the warning separately for each
login and after editing the address. Clients reject redirects. HTTPS always
verifies the certificate. HTTP exposes the password, second factor and
session token to anyone who can read the connection. Use a trusted private
network and a separate, low-privilege account. Always use a different
passphrase for the encrypted archive. This option changes the connection to
the center only. Portable archives still accept only offline or HTTPS sources.

## Windows full payload and import behavior

Windows uses `platform: "windows"` and exactly three preference fields:
`local_subscriptions` (stable ID, name, URL, cached nodes, refresh interval),
`routing` (general group preferences; no `custom-*` device groups), and `health`
(the common health policy). Destination custom domain/process rules and all
machine-specific security/connection settings are preserved. Imported references
must still compose into a valid destination configuration. A five-minute one-use
preview is required before apply, and local changes invalidate that preview.

The Windows IPC frame budget limits plaintext to 640 KiB and serialized envelopes
to 900 KiB. Native CNG encryption/decryption is checked against the shared public
Unicode vector. The sync account token is memory-only and separate from enrollment;
subsequent native requests need the random capability returned to the login window.
