-- Apply once, during a maintenance window, after backing up the database.
-- This file is never executed by the daemon. It requires ALTER, UPDATE,
-- CREATE and TRIGGER privileges. The runtime needs SELECT/UPDATE on user,
-- SELECT/INSERT on ssr_billing_receipt, and visibility of these triggers.
--
-- Both tables MUST use InnoDB. Inspect the existing user table before applying
-- this migration. If conversion is needed, review its operational impact and
-- run this separate, explicit migration during maintenance:
--     ALTER TABLE `user` ENGINE=InnoDB;
--
-- On old MySQL versions allowing only one trigger per table/event/timing,
-- merge the SET statements below into existing triggers before deployment.
-- The runtime checks these named triggers, so retain the names below.

ALTER TABLE `user`
    ADD COLUMN `ssr_billing_id` CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL;

UPDATE `user`
    SET `ssr_billing_id` = REPLACE(UUID(), '-', '')
    WHERE `ssr_billing_id` IS NULL;

ALTER TABLE `user`
    MODIFY COLUMN `ssr_billing_id` CHAR(32) CHARACTER SET ascii COLLATE ascii_bin
        NOT NULL DEFAULT '',
    ADD UNIQUE KEY `ssr_billing_user_identity` (`ssr_billing_id`);

CREATE TRIGGER `ssr_billing_user_insert`
    BEFORE INSERT ON `user` FOR EACH ROW
    SET NEW.ssr_billing_id = REPLACE(UUID(), '-', '');

CREATE TRIGGER `ssr_billing_user_update`
    BEFORE UPDATE ON `user` FOR EACH ROW
    SET NEW.ssr_billing_id = OLD.ssr_billing_id;

CREATE TABLE `ssr_billing_receipt` (
    `journal_id` CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `sequence` BIGINT UNSIGNED NOT NULL,
    `payload_hash` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `applied_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`journal_id`, `sequence`)
) ENGINE=InnoDB;

-- Do not expire receipts while any live journal or restorable journal backup
-- can replay their batches. Restoring a database and its journals requires a
-- coordinated backup/recovery plan; independently restoring either can lose
-- accounting or repeat an already forgotten receipt.
