package vn.iotstar;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

@Entity
@Table(name = "users")
class Account {
  @Id @GeneratedValue Long id;

  @Column(unique = true, nullable = false, length = 100)
  String email;

  @Column(nullable = false, length = 50)
  String fullName;

  String images = "";
  String passwordHash;
  boolean locked;
  Instant createdAt = Instant.now();
  @org.hibernate.annotations.UpdateTimestamp Instant updatedAt;

  Profile profile() {
    return new Profile(id, fullName, email, images, createdAt, updatedAt);
  }
}

record Profile(
    Long id, String fullName, String email, String images, Instant createdAt, Instant updatedAt) {}

interface Accounts extends JpaRepository<Account, Long> {
  Optional<Account> findByEmail(String email);
}
