-- Additive security migration. Earlier phase SQL files remain unchanged.
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_secret_enc text;
