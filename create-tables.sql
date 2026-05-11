CREATE TABLE IF NOT EXISTS hosts (
    images_count SMALLINT,
    vuln_images_count SMALLINT,
    max_mark DECIMAL(5,2),
    max_epss DECIMAL(5,2),
    seg VARCHAR(8),
    state VARCHAR(32),
    host VARCHAR(32) PRIMARY KEY,
    sys VARCHAR(64),
    admin VARCHAR(32),
    scan_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    ip VARCHAR(15)
);

CREATE TABLE IF NOT EXISTS images (
    hosts_count SMALLINT,
    max_mark DECIMAL(5,2),
    max_epss DECIMAL(5,2),
    name VARCHAR(64),
    hash VARCHAR(256) PRIMARY KEY,
    packs_count SMALLINT,
    vuln_packs_count SMALLINT,
    scan_time TIMESTAMP DEFAULT '2020-01-01 00:00:01'
);

CREATE TABLE IF NOT EXISTS hosts_images (
    host VARCHAR(32) NOT NULL,
    hash VARCHAR(256) NOT NULL,
    PRIMARY KEY (host, hash),
    FOREIGN KEY (host) REFERENCES hosts(host) ON DELETE CASCADE,
    FOREIGN KEY (hash) REFERENCES images(hash) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS images_packs (
    hash VARCHAR(256) NOT NULL,
    pack VARCHAR(32) NOT NULL,
    PRIMARY KEY (hash, pack),
    FOREIGN KEY (hash) REFERENCES images(hash) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS packs (
    images_count SMALLINT,
    max_mark DECIMAL(5,2),
    max_epss DECIMAL(5,2),
    pack VARCHAR(32) PRIMARY KEY,
    count_vulns INT,
    imp_vulns INT
);

CREATE TABLE IF NOT EXISTS vuls (
    packs_count SMALLINT,
    mark DECIMAL(5,2),
    epss DECIMAL(5,2),
    cve VARCHAR(20) PRIMARY KEY,
    sev INT
);

CREATE TABLE IF NOT EXISTS packs_vuls (
    pack VARCHAR(32) NOT NULL,
    cve VARCHAR(20) NOT NULL,
    PRIMARY KEY (pack, cve),
    FOREIGN KEY (cve) REFERENCES vuls(cve) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS configs (
    host VARCHAR(32) PRIMARY KEY,
    file VARCHAR(256),
    str INT,
    problem VARCHAR(512)
);

CREATE TABLE IF NOT EXISTS caps (
    host VARCHAR(32) PRIMARY KEY,
    privileged BOOLEAN,
    cap_add VARCHAR(256),
    user VARCHAR(64),
    readonly_rootfs BOOLEAN,
    network VARCHAR(32),
    mounts VARCHAR(512),
    memory VARCHAR(32),
    cpus VARCHAR(32),
    pids VARCHAR(32),
    log VARCHAR(256)
);
