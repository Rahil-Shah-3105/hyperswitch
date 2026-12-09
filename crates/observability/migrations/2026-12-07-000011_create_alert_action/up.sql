CREATE TABLE alert_action (
    id          VARCHAR(64) NOT NULL,
    version     INT         NOT NULL,
    rule_id     VARCHAR(64) NOT NULL,
    config      JSONB       NOT NULL,
    status      VARCHAR(32) NOT NULL,
    priority    INT         NOT NULL,
    created_by  VARCHAR(64) NOT NULL,
    created_at  TIMESTAMP   NOT NULL,
    PRIMARY KEY (id, version)
);

CREATE INDEX alert_action_rule_id_idx ON alert_action (rule_id, id, version DESC);
