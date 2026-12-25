-- Passages through an agent to one device in the customer's network, for
-- FullZit (off by default: a switch for the console, one per site with an
-- end, and a right of the connection).
ALTER TABLE sites ADD COLUMN lan_passage_until timestamptz;
ALTER TABLE api_tokens ADD COLUMN lan_passage boolean NOT NULL DEFAULT false;
-- The addresses of a connection were entered by an administrator (also
-- none): a renewal keeps them.
ALTER TABLE fullzit_connections ADD COLUMN address_set boolean NOT NULL DEFAULT false;
CREATE TABLE lan_passages (
    id           bigserial PRIMARY KEY,
    device_id    bigint NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    site_id      bigint NOT NULL,
    customer_id  bigint NOT NULL,
    token_id     bigint NOT NULL,
    created_by   text NOT NULL,
    address      text NOT NULL,
    port         int NOT NULL,
    minutes      int NOT NULL,
    reason       text NOT NULL,
    status       text NOT NULL CHECK (status IN ('pending_approval', 'open', 'ended', 'refused')),
    approved     boolean NOT NULL DEFAULT false,
    approved_by  text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL,
    expires_at   timestamptz NOT NULL,
    ended_at     timestamptz,
    end_reason   text NOT NULL DEFAULT '',
    connections  int NOT NULL DEFAULT 0,
    bytes_to     bigint NOT NULL DEFAULT 0,
    bytes_from   bigint NOT NULL DEFAULT 0
);
CREATE INDEX lan_passages_active ON lan_passages(customer_id) WHERE status IN ('pending_approval', 'open');
CREATE INDEX lan_passages_device ON lan_passages(device_id, id DESC);
