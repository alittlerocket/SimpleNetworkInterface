DROP TABLE IF EXISTS capture_status;
DROP TABLE IF EXISTS usage_by_protocol;
DROP TABLE IF EXISTS usage;
DROP TABLE IF EXISTS device_addresses;
DROP TABLE IF EXISTS devices;
DROP TABLE IF EXISTS device_groups;

CREATE TABLE device_groups(
    group_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name TEXT NOT NULL UNIQUE
);

CREATE TABLE devices(
    mac MACADDR NOT NULL PRIMARY KEY,
    first_seen TIMESTAMPTZ NOT NULL,
    last_seen TIMESTAMPTZ NOT NULL,
    label TEXT,
    group_id BIGINT REFERENCES device_groups(group_id) ON DELETE SET NULL
);

CREATE TABLE device_addresses(
    mac MACADDR REFERENCES devices(mac),
    ip INET NOT NULL,
    last_seen TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (mac, ip)
);

CREATE TABLE usage(
    mac MACADDR REFERENCES devices(mac),
    bucket_start TIMESTAMPTZ NOT NULL,
    bucket_end TIMESTAMPTZ NOT NULL,
    bytes_sent BIGINT NOT NULL,
    bytes_received BIGINT NOT NULL,
    packets_sent BIGINT NOT NULL,
    packets_received BIGINT NOT NULL,
    bytes_sent_multicast BIGINT NOT NULL,
    packets_sent_multicast BIGINT NOT NULL,
    bytes_sent_broadcast BIGINT NOT NULL,
    packets_sent_broadcast BIGINT NOT NULL,
    PRIMARY KEY(mac, bucket_start)
);

CREATE INDEX usage_bucket_start_idx ON usage(bucket_start);

CREATE TABLE usage_by_protocol(
    mac MACADDR NOT NULL,
    bucket_start TIMESTAMPTZ NOT NULL,
    protocol TEXT NOT NULL CHECK (protocol IN ('tcp', 'udp', 'icmp', 'other')),
    bytes_sent BIGINT NOT NULL,
    bytes_received BIGINT NOT NULL,
    packets_sent BIGINT NOT NULL,
    packets_received BIGINT NOT NULL,
    PRIMARY KEY(mac, bucket_start, protocol),
    FOREIGN KEY(mac, bucket_start) REFERENCES usage(mac, bucket_start)
);

CREATE TABLE capture_status(
    flushed_at TIMESTAMPTZ NOT NULL PRIMARY KEY
);