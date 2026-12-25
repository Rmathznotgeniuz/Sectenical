package com.sectenical.workflow;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;

@Component
public class WorkflowDefinitionCipher {
    private static final String PREFIX = "ENCv1:";
    private final String configuredKey;
    private final SecureRandom random = new SecureRandom();

    public WorkflowDefinitionCipher(@Value("${SECTENICAL_WORKFLOW_ENCRYPTION_KEY:}") String configuredKey) {
        this.configuredKey = configuredKey;
    }

    public boolean isConfigured() {
        try { return Base64.getDecoder().decode(configuredKey).length == 32; }
        catch (IllegalArgumentException ex) { return false; }
    }

    private SecretKeySpec key() {
        if (!isConfigured()) throw new IllegalStateException("Configure SECTENICAL_WORKFLOW_ENCRYPTION_KEY as a Base64-encoded 32-byte key.");
        return new SecretKeySpec(Base64.getDecoder().decode(configuredKey), "AES");
    }

    public String encrypt(String plaintext) {
        byte[] iv = new byte[12];
        random.nextBytes(iv);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key(), new GCMParameterSpec(128, iv));
            byte[] encrypted = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
            byte[] payload = new byte[iv.length + encrypted.length];
            System.arraycopy(iv, 0, payload, 0, iv.length);
            System.arraycopy(encrypted, 0, payload, iv.length, encrypted.length);
            return PREFIX + Base64.getEncoder().encodeToString(payload);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Unable to encrypt the workflow definition.", ex);
        }
    }

    public String decrypt(String stored) {
        if (stored == null || !stored.startsWith(PREFIX)) return stored;
        try {
            byte[] payload = Base64.getDecoder().decode(stored.substring(PREFIX.length()));
            if (payload.length < 28) throw new IllegalArgumentException("Invalid encrypted definition.");
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, payload, 0, 12));
            return new String(cipher.doFinal(payload, 12, payload.length - 12), StandardCharsets.UTF_8);
        } catch (AEADBadTagException ex) {
            throw new IllegalStateException("The workflow encryption key is incorrect or the definition was modified.", ex);
        } catch (GeneralSecurityException | IllegalArgumentException ex) {
            throw new IllegalStateException("Unable to decrypt the workflow definition.", ex);
        }
    }
}
