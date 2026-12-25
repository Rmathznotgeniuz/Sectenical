package com.sectenical.workflow;

import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

class WorkflowDefinitionCipherTest {
    private WorkflowDefinitionCipher cipher() {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        return new WorkflowDefinitionCipher(Base64.getEncoder().encodeToString(key));
    }

    @Test
    void encryptsWithUniqueNoncesAndReadsLegacyDefinitions() {
        WorkflowDefinitionCipher cipher = cipher();
        String definition = "{\"nodes\":[],\"connections\":[]}";
        String first = cipher.encrypt(definition);
        String second = cipher.encrypt(definition);
        assertNotEquals(first, second);
        assertFalse(first.contains(definition));
        assertEquals(definition, cipher.decrypt(first));
        assertEquals(definition, cipher.decrypt(definition));
    }

    @Test
    void rejectsMissingWrongAndTamperedKeysOrCiphertext() {
        WorkflowDefinitionCipher cipher = cipher();
        String encrypted = cipher.encrypt("definition");
        assertThrows(IllegalStateException.class, () -> new WorkflowDefinitionCipher("").encrypt("definition"));
        assertThrows(IllegalStateException.class, () -> cipher().decrypt(encrypted));
        byte[] payload = Base64.getDecoder().decode(encrypted.substring("ENCv1:".length()));
        payload[payload.length - 1] ^= 1;
        String tampered = "ENCv1:" + Base64.getEncoder().encodeToString(payload);
        assertThrows(IllegalStateException.class, () -> cipher.decrypt(tampered));
    }
}
