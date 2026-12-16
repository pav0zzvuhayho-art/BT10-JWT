package vn.iotstar;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.*;
import com.nimbusds.jwt.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.Instant;
import java.util.*;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

record LoginResponse(String token, long expiresIn, String refreshToken, Instant refreshExpiresAt) {}

@Service
class Tokens {
  private final Sessions sessions;
  private final SecureRandom rng = new SecureRandom();
  private final byte[] key;
  private static final String ISSUER = "bt10-jwt";

  Tokens(Sessions sessions) {
    this.sessions = sessions;
    String config = System.getenv("JWT_SECRET_BASE64");
    key = config == null ? randomBytes() : Base64.getDecoder().decode(config);
    if (key.length < 32) throw new IllegalStateException("JWT key requires at least 32 bytes");
  }

  private byte[] randomBytes() {
    byte[] bytes = new byte[32];
    rng.nextBytes(bytes);
    return bytes;
  }

  static String hash(String raw) {
    try {
      return HexFormat.of()
          .formatHex(
              MessageDigest.getInstance("SHA-256").digest(raw.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException ex) {
      throw new IllegalStateException(ex);
    }
  }

  static ResponseStatusException denied() {
    return new ResponseStatusException(HttpStatus.UNAUTHORIZED);
  }

  LoginResponse issue(Account account) {
    TokenSession row = new TokenSession();
    row.account = account;
    row.jti = UUID.randomUUID().toString();
    row.issuedAt = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
    row.accessExpiresAt = row.issuedAt.plusSeconds(900);
    row.refreshExpiresAt = row.issuedAt.plusSeconds(604800);
    String refresh = Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes());
    row.refreshHash = hash(refresh);
    JWTClaimsSet claims =
        new JWTClaimsSet.Builder()
            .issuer(ISSUER)
            .subject(account.email)
            .jwtID(row.jti)
            .issueTime(Date.from(row.issuedAt))
            .expirationTime(Date.from(row.accessExpiresAt))
            .build();
    SignedJWT jwt =
        new SignedJWT(
            new JWSHeader.Builder(JWSAlgorithm.HS256).type(JOSEObjectType.JWT).build(), claims);
    try {
      jwt.sign(new MACSigner(key));
    } catch (JOSEException ex) {
      throw new IllegalStateException(ex);
    }
    sessions.save(row);
    return new LoginResponse(jwt.serialize(), 900000, refresh, row.refreshExpiresAt);
  }

  Optional<Account> authenticate(String raw) {
    try {
      SignedJWT jwt = SignedJWT.parse(raw);
      if (!JWSAlgorithm.HS256.equals(jwt.getHeader().getAlgorithm())
          || !jwt.verify(new MACVerifier(key))) return Optional.empty();
      JWTClaimsSet c = jwt.getJWTClaimsSet();
      Instant now = Instant.now();
      if (!ISSUER.equals(c.getIssuer())
          || c.getJWTID() == null
          || c.getExpirationTime() == null
          || !c.getExpirationTime().toInstant().isAfter(now)) return Optional.empty();
      return sessions
          .findById(c.getJWTID())
          .filter(
              r ->
                  r.revokedAt == null
                      && r.accessExpiresAt.isAfter(now)
                      && r.account.email.equals(c.getSubject())
                      && !r.account.locked)
          .map(r -> r.account);
    } catch (java.text.ParseException | JOSEException | IllegalArgumentException ex) {
      return Optional.empty();
    }
  }

  // Lock the old row until both revocation and replacement have committed.
  private TokenSession active(String raw) {
    return sessions
        .findByRefreshHash(hash(raw))
        .filter(r -> r.revokedAt == null && r.refreshExpiresAt.isAfter(Instant.now()))
        .orElseThrow(Tokens::denied);
  }

  @Transactional
  public LoginResponse refresh(String raw) {
    TokenSession old = active(raw);
    if (old.account.locked) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
    old.revoke("ROTATED");
    return issue(old.account);
  }

  @Transactional
  public void revoke(String raw) {
    active(raw).revoke("LOGOUT");
  }
}
