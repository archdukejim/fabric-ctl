package org.fabric.keycloak;

import jakarta.ws.rs.core.MultivaluedMap;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.FlowStatus;
import org.keycloak.authentication.authenticators.browser.UsernamePasswordForm;
import org.keycloak.models.UserCredentialModel;
import org.keycloak.models.UserModel;

/** Spike Q22: Keycloak's own user-name-and-password step, which also sets a carried person's password again from
 *  what they just typed, once, so that the directory makes their Kerberos keys. */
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
            // the sign-in stands; the mark stays, so the next sign-in tries again
            LOG.warnf("fabric: %s's password could not be set again: %s", user.getUsername(), e.getMessage());
        }
    }
}
