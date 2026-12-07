-- The owner now picks (or creates) each assistant's identity on the sign-in page, so agents never
-- register themselves. Placeholder agents left by the self-registration flow (identity_status
-- 'unbound') lose their tokens and connection bindings: the next sign-in shows the picker instead.
UPDATE oauth_tokens SET revoked = 1 WHERE agent_id IN (SELECT id FROM agents WHERE identity_status = 'unbound');
UPDATE oauth_refresh_tokens SET revoked = 1 WHERE agent_id IN (SELECT id FROM agents WHERE identity_status = 'unbound');
DELETE FROM agent_bindings WHERE agent_id IN (SELECT id FROM agents WHERE identity_status = 'unbound');
