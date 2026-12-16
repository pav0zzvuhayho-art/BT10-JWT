package vn.iotstar;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import com.fasterxml.jackson.databind.*;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(properties = "spring.datasource.url=jdbc:h2:mem:test;DB_CLOSE_DELAY=-1")
@AutoConfigureMockMvc(printOnlyOnFailure = false)
class ApplicationTests {
  @Autowired MockMvc mvc;
  @Autowired Accounts users;
  @Autowired Sessions sessions;
  @Autowired ObjectMapper json;
  String email = UUID.randomUUID() + "@example.org";
  String body;
  JsonNode pair;

  @BeforeEach
  void setup() throws Exception {
    body =
        json.writeValueAsString(
            Map.of("email", email, "password", "sample123", "fullName", "Sinh viên"));
    send("signup", body, 200);
    pair = send("login", body, 200);
  }

  JsonNode send(String action, String data, int code) throws Exception {
    var response =
        mvc.perform(post("/auth/" + action).contentType("application/json").content(data))
            .andExpect(status().is(code))
            .andReturn()
            .getResponse();
    return json.readTree(response.getContentAsByteArray());
  }

  String refresh(JsonNode p) {
    return json.createObjectNode().put("refreshToken", p.get("refreshToken").asText()).toString();
  }

  void me(JsonNode p, int code) throws Exception {
    mvc.perform(get("/users/me").header("Authorization", "Bearer " + p.get("token").asText()))
        .andExpect(status().is(code));
  }

  @Test
  void lifecycle() throws Exception {
    me(pair, 200);
    mvc.perform(get("/users").header("Authorization", "Bearer " + pair.get("token").asText()))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$[0].passwordHash").doesNotExist());
    JsonNode next = send("refresh", refresh(pair), 200);
    assertNotEquals(pair, next);
    me(pair, 401);
    send("refresh", refresh(pair), 401);
    me(next, 200);
    send("revoke", refresh(next), 204);
    me(next, 401);
    send("refresh", refresh(next), 401);
  }

  @Test
  void invalidRequests() throws Exception {
    send("signup", body, 409);
    send("login", body.replace("sample123", "incorrect"), 401);
    send("signup", "{}", 400);
    mvc.perform(get("/users/me")).andExpect(status().isUnauthorized());
    mvc.perform(
            get("/users/me").header("Authorization", "Bearer " + pair.get("token").asText() + "aa"))
        .andExpect(status().isUnauthorized());
    var a = users.findByEmail(email).orElseThrow();
    a.locked = true;
    users.save(a);
    send("login", body, 403);
    me(pair, 401);
  }

  @Test
  void expiry() throws Exception {
    var row =
        sessions.findByRefreshHash(Tokens.hash(pair.get("refreshToken").asText())).orElseThrow();
    row.accessExpiresAt = Instant.EPOCH;
    row.refreshExpiresAt = Instant.EPOCH;
    sessions.save(row);
    me(pair, 401);
    send("refresh", refresh(pair), 401);
  }

  @Test
  void concurrentRefresh() throws Exception {
    var pool = Executors.newFixedThreadPool(2);
    try {
      var gate = new CyclicBarrier(2);
      Callable<Integer> call =
          () -> {
            gate.await(5, TimeUnit.SECONDS);
            return mvc.perform(
                    post("/auth/refresh").contentType("application/json").content(refresh(pair)))
                .andReturn()
                .getResponse()
                .getStatus();
          };
      var one = pool.submit(call);
      var two = pool.submit(call);
      assertEquals(
          Set.of(200, 401), Set.of(one.get(10, TimeUnit.SECONDS), two.get(10, TimeUnit.SECONDS)));
    } finally {
      pool.shutdownNow();
    }
  }
}
