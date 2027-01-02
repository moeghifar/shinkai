-- Version 2: what the list of devices will show. Both columns stay empty until it is built.
ALTER TABLE shinkai_sessions
    ADD COLUMN user_agent   text  CHECK (char_length(user_agent) <= 200),
    ADD COLUMN last_ip_hash bytea CHECK (octet_length(last_ip_hash) = 32);
