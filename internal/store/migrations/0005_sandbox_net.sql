CREATE TABLE IF NOT EXISTS sandbox_net (
    sandbox_id  TEXT PRIMARY KEY,
    netns_name  TEXT NOT NULL,
    netns_path  TEXT NOT NULL,
    host_veth   TEXT NOT NULL,
    peer_mac    TEXT NOT NULL,
    host_mac    TEXT NOT NULL DEFAULT '',
    ip_addr     TEXT NOT NULL,
    gateway_ip  TEXT NOT NULL,
    nft_active  INTEGER NOT NULL DEFAULT 0,
    tc_kbps     INTEGER NOT NULL DEFAULT 0,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sandbox_net_veth ON sandbox_net(host_veth);
