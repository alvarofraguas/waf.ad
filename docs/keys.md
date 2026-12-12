# Key, Certificate and Token Lifecycle

## Pack signing key

### Key generation

    packsign keygen -key signing.key -pub signing.pub

The key is encrypted with a passphrase (PBKDF2-SHA256 + AES-256-GCM).
Add `-unencrypted` only for automated pipelines where a passphrase prompt
is not possible.

### Key storage

- Keep the private key on a single operator workstation.  Back it up
  encrypted to a second offline medium.
- Distribute only the `.pub` file to agents and front doors.

### Signing-key rotation

1. Generate a new key pair on the operator workstation:

       packsign keygen -key new.key -pub new.pub

2. Copy `new.pub` to every front door's `-pub` directory (or append it to
   the single pub file) and reload (SIGHUP / `sc control ... paramchange`).
   The front door now accepts packs signed by either key.

3. Sign the next pack with the new key.  Deliver it to every host. The
   agent sees the unknown key, opens a `pack.new-signing-key` case, and
   the operator taps **Accept signing key** in the Telegram notification.

4. After every host accepted the new key and the new pack is in force,
   tap **Retire signing key** on the old key's case (or retire it via
   the agent store directly).

5. Remove the old `.pub` file from the front door directory and reload.

6. Destroy the old private key.

### Key compromise

If the signing key is compromised:

1. Generate a replacement immediately.
2. Push the new public key to every front door (step 2 above).
3. Sign a pack with sequence > current with the new key; deliver it.
4. Accept the new key and retire the old key on every agent.
5. Remove the old public key from front doors.
6. Revoke any packs signed by the compromised key that are still in force.

## Watcher certificates

### Automatic renewal

Client certificates have a 365-day lifetime.  The notifier checks on each
connection: when the certificate is within 30 days of expiry it calls
`POST /v1/renew` on the watcher (mTLS-authenticated, no token) and
replaces the certificate file atomically.

### Manual renewal

If a certificate has already expired, the notifier cannot authenticate.
Re-enroll the host:

1. Remove `watch-client.crt` from the notifier's state directory.
2. Set `WEA_WATCH_ENROLL_TOKEN` in the env file to a fresh token
   (`wea-watch token -host NAME` on the watcher).
3. Restart the notifier.  It enrolls and clears the token from the env
   file.

### Watcher CA rotation

1. On the new watcher, generate a fresh CA (`wea-watch init`).
2. Enroll each host with a new token.  The notifier stores the new CA
   alongside the new certificate.
3. Decommission the old watcher.

## Enrollment tokens

After a successful enrollment the notifier clears the
`WEA_WATCH_ENROLL_TOKEN` line in its env file (set via
`WEA_NOTIFY_ENV_FILE`).  A spent token stored on disk is a
credential-hygiene risk.

## Telegram bot token

The bot token is a long-lived credential.  To rotate it:

1. Create a new bot with BotFather or regenerate the token.
2. Update `WEA_TELEGRAM_BOT_TOKEN` in the notifier env file on every
   host.
3. Restart the notifier.
4. Revoke the old token with BotFather.

## Ollama API key

The key is used for the summary model only.

1. Generate a new key in the Ollama dashboard.
2. Update `WEA_OLLAMA_API_KEY` in the notifier env file.
3. Restart the notifier.
4. Revoke the old key.

## Secret inventory

| Secret | Location | Rotation |
|--------|----------|----------|
| Pack signing key | Operator workstation | See above |
| Watcher CA key | Watcher host | On CA replacement |
| Watcher client cert | Notifier state dir | Auto-renewed at 30d before expiry |
| Enrollment token | Env file (cleared after use) | One-time |
| Telegram bot token | Env file | Manual |
| Ollama API key | Env file | Manual |
