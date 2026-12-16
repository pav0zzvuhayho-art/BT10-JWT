package vn.iotstar;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.Optional;
import org.springframework.data.jpa.repository.*;

@Entity
@Table(name = "token_sessions")
class TokenSession {
  @Id String jti;

  @ManyToOne(optional = false)
  Account account;

  @Column(unique = true, nullable = false, length = 64)
  String refreshHash;

  Instant issuedAt, accessExpiresAt, refreshExpiresAt, revokedAt;
  String reason;

  void revoke(String cause) {
    revokedAt = Instant.now();
    reason = cause;
  }
}

interface Sessions extends JpaRepository<TokenSession, String> {
  @org.springframework.transaction.annotation.Transactional
  @Lock(LockModeType.PESSIMISTIC_WRITE)
  Optional<TokenSession> findByRefreshHash(String hash);
}

