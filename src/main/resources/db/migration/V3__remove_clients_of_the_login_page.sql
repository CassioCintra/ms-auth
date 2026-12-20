DELETE FROM oauth2_authorization_consent
 WHERE registered_client_id IN (SELECT id FROM oauth2_registered_client WHERE client_id IN ('swagger-ui', 'dashboard-frontend'));

DELETE FROM oauth2_authorization
 WHERE registered_client_id IN (SELECT id FROM oauth2_registered_client WHERE client_id IN ('swagger-ui', 'dashboard-frontend'));

DELETE FROM oauth2_registered_client
 WHERE client_id IN ('swagger-ui', 'dashboard-frontend');
