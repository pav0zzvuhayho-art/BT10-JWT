package vn.iotstar;

import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.util.*;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

record RegisterUserModel(
    @Email @NotBlank @Size(max = 100) String email,
    @NotBlank @Size(min = 6, max = 72) String password,
    @NotBlank @Size(max = 50) String fullName) {}

record LoginUserModel(@Email @NotBlank String email, @NotBlank @Size(max = 72) String password) {}

record TokenRequest(@NotBlank @Size(max = 128) String refreshToken) {}

@RestController
@RequestMapping("/auth")
class AuthenticationController {
  private final Accounts users;
  private final Tokens tokens;
  private final BCryptPasswordEncoder encoder;

  AuthenticationController(Accounts users, Tokens tokens, BCryptPasswordEncoder encoder) {
    this.users = users;
    this.tokens = tokens;
    this.encoder = encoder;
  }

  private String normalize(String email) {
    return email.trim().toLowerCase(Locale.ROOT);
  }

  private void checkLength(String password) {
    if (password.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > 72)
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
  }

  @PostMapping("/signup")
  Profile signup(@Valid @RequestBody RegisterUserModel input) {
    checkLength(input.password());
    Account a = new Account();
    a.email = normalize(input.email());
    a.fullName = input.fullName().trim();
    a.passwordHash = encoder.encode(input.password());
    try {
      return users.saveAndFlush(a).profile();
    } catch (DataIntegrityViolationException ex) {
      throw new ResponseStatusException(HttpStatus.CONFLICT);
    }
  }

  @PostMapping("/login")
  LoginResponse login(@Valid @RequestBody LoginUserModel input) {
    checkLength(input.password());
    Account a = users.findByEmail(normalize(input.email())).orElseThrow(Tokens::denied);
    if (!encoder.matches(input.password(), a.passwordHash)) throw Tokens.denied();
    if (a.locked) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
    return tokens.issue(a);
  }

  @PostMapping("/refresh")
  LoginResponse refresh(@Valid @RequestBody TokenRequest r) {
    return tokens.refresh(r.refreshToken());
  }

  @PostMapping("/revoke")
  @ResponseStatus(HttpStatus.NO_CONTENT)
  void revoke(@Valid @RequestBody TokenRequest r) {
    tokens.revoke(r.refreshToken());
  }
}

@RestController
class UserController {
  private final Accounts accounts;

  UserController(Accounts accounts) {
    this.accounts = accounts;
  }

  @GetMapping("/users/me")
  Profile me(@AuthenticationPrincipal Account user) {
    return user.profile();
  }

  @GetMapping({"/users", "/users/"})
  List<Profile> all() {
    return accounts.findAll().stream().map(Account::profile).toList();
  }
}

@org.springframework.stereotype.Controller
class AuthController {
  @GetMapping({"/", "/login"})
  String login() {
    return "forward:/login.html";
  }

  @GetMapping("/user/profile")
  String profile() {
    return "forward:/profile.html";
  }
}
