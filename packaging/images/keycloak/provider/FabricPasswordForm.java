package org.fabric.keycloak;

import jakarta.ws.rs.core.MultivaluedMap;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.FlowStatus;
import org.keycloak.authentication.authenticators.browser.UsernamePasswordForm;
import org.keycloak.models.UserCredentialModel;
import org.keycloak.models.UserModel;

/**
 * Keycloak's own user-name-and-password step, which also makes a carried person's Kerberos keys (manual 1.3.7.16.3).
 *
 * A person carried into a new domain with their password hash signs in by password, but the directory cannot make
 * Kerberos keys from a hash. fabric marks such a person in the directory (fabricRekeyPending, read here as the user
 * attribute MARK). When a marked person has just signed in with the right password, this step sets that same
 * password again through the directory link, so the directory makes the keys, and removes the mark. It happens
 * once; a wrong password sets nothing; a failure leaves the sign-in standing and the mark in place for next time.
 */
public class FabricPasswordForm extends UsernamePasswordForm {
    static final String MARK = "fabric_rekey_pending";
    private static final Logger LOG = Logger.getLogger(FabricPasswordForm.class);

    @Override
    public void action(AuthenticationFlowContext context) {
        MultivaluedMap<String, String> form = context.getHttpRequest().getDecodedFormParameters();
        String typed = form.getFirst("password");
        super.action(context);
        UserModel user = context.getUser();
        if (context.getStatus() != FlowStatus.SUCCESS || user == null || typed == null || typed.isEmpty()
                || user.getFirstAttribute(MARK) == null) {
            return;
        }
        try {
            // the password was just checked against the directory: the same one, written through the directory link
            user.credentialManager().updateCredential(UserCredentialModel.password(typed, false));
            user.removeAttribute(MARK);
            LOG.infof("fabric: %s's password was set again from itself (Kerberos keys made)", user.getUsername());
        } catch (RuntimeException e) {
            LOG.warnf("fabric: %s's password could not be set again: %s", user.getUsername(), e.getMessage());
        }
    }
}
