package com.sikida.security.intelligence;

import org.junit.Test;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class CirclHashLookupClientTest {
    @Test
    public void acceptsLowercaseSha256() {
        assertTrue(CirclHashLookupClient.isValidSha256(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"));
    }

    @Test
    public void acceptsUppercaseSha256() {
        assertTrue(CirclHashLookupClient.isValidSha256(
                "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"));
    }

    @Test
    public void rejectsNullWrongLengthAndNonHexValues() {
        assertFalse(CirclHashLookupClient.isValidSha256(null));
        assertFalse(CirclHashLookupClient.isValidSha256("abcd"));
        assertFalse(CirclHashLookupClient.isValidSha256(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg"));
    }
}
