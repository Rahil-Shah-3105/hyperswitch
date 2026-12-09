CREATE TABLE alert_label (
    occurrence_id VARCHAR(64)  NOT NULL,
    rule_id       VARCHAR(64)  NOT NULL,
    key           VARCHAR(64)  NOT NULL,
    value         VARCHAR(255) NOT NULL,
    created_at    TIMESTAMP    NOT NULL,
    PRIMARY KEY (occurrence_id, key)
);

CREATE INDEX alert_label_search_idx ON alert_label (key, value, created_at DESC, occurrence_id DESC);
CREATE INDEX alert_label_grouping_idx ON alert_label (rule_id, key, value, occurrence_id DESC);
