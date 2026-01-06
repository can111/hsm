package com.stelikon.cex.signatureservice.service;

import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory cache for key metadata (alias, publicKey, curve, fingerprint).
 * Used by both SoftHSM and CEX profiles to avoid repeated HSM queries.
 */
@Service
public class KeyCacheService {

    private static final class KeyCacheEntry {
        private final String alias;
        private final String publicKeyBase64;
        private final String curve;
        private final String publicKeyFingerprint;
        private final Instant createdAt;

        private KeyCacheEntry(String alias, String publicKeyBase64, String curve, String publicKeyFingerprint, Instant createdAt) {
            this.alias = alias;
            this.publicKeyBase64 = publicKeyBase64;
            this.curve = curve;
            this.publicKeyFingerprint = publicKeyFingerprint;
            this.createdAt = createdAt;
        }
    }

    private final ConcurrentHashMap<String, KeyCacheEntry> aliasToEntry = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, String> fingerprintToAlias = new ConcurrentHashMap<>();

    public void put(String alias, String publicKeyBase64, String curve, String publicKeyFingerprint) {
        if (alias == null || alias.isBlank()) return;
        KeyCacheEntry entry = new KeyCacheEntry(alias, publicKeyBase64, curve, publicKeyFingerprint, Instant.now());
        aliasToEntry.put(alias, entry);
        if (publicKeyFingerprint != null && !publicKeyFingerprint.isBlank()) {
            fingerprintToAlias.put(publicKeyFingerprint, alias);
        }
    }

    public Optional<Map<String, Object>> getKeyInfo(String alias) {
        KeyCacheEntry entry = aliasToEntry.get(alias);
        if (entry == null) return Optional.empty();
        return Optional.of(Map.of(
                "keyLabel", entry.alias,
                "publicKey", entry.publicKeyBase64,
                "curve", entry.curve,
                "fingerprint", entry.publicKeyFingerprint,
                "createdAt", entry.createdAt.toString()
        ));
    }

    public Optional<String> getPublicKeyBase64(String alias) {
        KeyCacheEntry entry = aliasToEntry.get(alias);
        return entry == null ? Optional.empty() : Optional.ofNullable(entry.publicKeyBase64);
    }

    public Optional<String> getCurve(String alias) {
        KeyCacheEntry entry = aliasToEntry.get(alias);
        return entry == null ? Optional.empty() : Optional.ofNullable(entry.curve);
    }

    public Optional<String> resolveAliasByFingerprint(String publicKeyFingerprint) {
        String alias = fingerprintToAlias.get(publicKeyFingerprint);
        return Optional.ofNullable(alias);
    }

    public List<Map<String, Object>> listKeyInfos() {
        if (aliasToEntry.isEmpty()) return Collections.emptyList();
        List<Map<String, Object>> out = new ArrayList<>(aliasToEntry.size());
        for (KeyCacheEntry e : aliasToEntry.values()) {
            out.add(Map.of(
                    "keyLabel", e.alias,
                    "publicKey", e.publicKeyBase64,
                    "curve", e.curve
            ));
        }
        return out;
    }
}


