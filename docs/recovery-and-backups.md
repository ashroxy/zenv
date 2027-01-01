# Recovery and backups

## Default settings vs. custom site rules

ZenV calculates Vault passwords from your inputs instead of saving the passwords.

- **Default settings** still depend on your master key, the site, the username, the rotation number and the profile. Each new profile gets its own random ID, and current (version 2) passwords depend on it. Your master key alone is not enough on a new device.
- **Custom site rules** (length, character types, rotation number) are saved with each Vault entry, called a "recipe". Recipes are encrypted in device storage once the vault has been unlocked with your master key.

The core recovery code uses a separate format, called a policy capsule, which holds the settings for one account.

## `.cvx` encrypted backups

A backup contains the current profile's saved recipes (`PasswordRecipe[]`, exported by `services/storageService.ts`), not policy capsules. It is encrypted with AES-256-GCM, using a key made from your backup password with PBKDF2-SHA256.

**Export**

1. In **Settings**, find **Backup Data**.
2. Enter a strong encryption password. The export screen does not require a minimum strength.
3. Press the arrow, then **Save Backup File**.
4. Copy the file off the device.

**Restore**

1. In **Settings**, under **Restore Data**, select the `.cvx` file.
2. Enter the backup password and confirm.

Entries that fail validation are skipped. A wrong password or a changed file makes decryption fail. A backup does not include changes made after you exported it.

Restoring merges entries into the current profile. If an entry has the same site and username as an existing one but a different entry ID, the existing one is kept.

> **Warning:** recipes and `.cvx` files do not include the profile ID, and a new profile gets a new one. Version 2 entries restored into a new profile or on a new device will produce different passwords. A `.cvx` file alone does not get those passwords back.

## Recovery shares

The app defaults to **2-of-3** shares (any two of three) and allows up to 8 total shares. The core code in `core/src/recovery.rs` allows up to 16. The shares use GF(256) secret sharing to rebuild a random key that opens one sealed policy capsule. They do not rebuild your master key or the raw Argon2id root.

Limitations:

- Recovery needs at least the threshold number of shares **and** the sealed capsule. The shares do not contain it.
- Shares from different sets cannot be mixed.
- A sealed capsule is a snapshot. Later changes are not added to it.
- The core recovery code has no expiry or revocation.
- Checking who issued a share requires comparing it with an already trusted public key. This check is optional in the core code.
- One invalid, duplicated or mismatched share makes the attempt fail.
- Creating a new set of shares does not cancel an old set.
- The **Recovery** screen (`RecoveryPanel.tsx`) wraps placeholder values (`zenv-authority` / `primary`), not your saved Vault recipes.
- That screen cannot save the sealed capsule or load saved shares. It can only test the set it has just created.

**Do not rely on the app's recovery shares to get your Vault back after losing a device.**
