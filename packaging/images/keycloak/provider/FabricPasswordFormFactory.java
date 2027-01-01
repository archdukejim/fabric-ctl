package org.fabric.keycloak;

import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.authenticators.browser.UsernamePasswordFormFactory;
import org.keycloak.models.KeycloakSession;

public class FabricPasswordFormFactory extends UsernamePasswordFormFactory {
    public static final String ID = "fabric-username-password-form";
    private static final FabricPasswordForm SINGLETON = new FabricPasswordForm();

    @Override
    public Authenticator create(KeycloakSession session) {
        return SINGLETON;
    }

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public String getDisplayType() {
        return "fabric: user name and password (sets a carried password again, once)";
    }

    @Override
    public String getHelpText() {
        return "Keycloak's user name and password form. A person marked by fabric's carry-over has their password "
                + "set again from what they typed, once, so the directory makes their Kerberos keys.";
    }
}
