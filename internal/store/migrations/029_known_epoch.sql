-- The "known browser" cookie is a MAC over the user ID and this number.
-- It goes up when the password is changed or reset, the second factor is
-- reset, the account is disabled or the user signs out everywhere, so
-- older cookies no longer count as a known browser.
ALTER TABLE users ADD COLUMN known_epoch bigint NOT NULL DEFAULT 0;
