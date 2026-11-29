/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat Audit (Variant 3)
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.ByteArrayInputStream;
import java.io.InvalidClassException;
import java.io.InvalidObjectException;
import java.io.ObjectInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.HashMap;
import java.util.Properties;
import org.dummy.insecure.framework.VulnerableTaskHolder;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.Test;
import org.owasp.webgoat.WithWebGoatUser;
import org.owasp.webgoat.container.plugins.LessonTest;
import org.owasp.webgoat.lessons.deserialization.SerializationHelper;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MvcResult;

/**
 * Defensive security regression test suite for Variant 3 (OWASP WebGoat — Serialization & XXE).
 * Security assertions are expected to FAIL on the unmodified vulnerable baseline and PASS 100%
 * after architectural remediation, while functional tests PASS in both states.
 */
@WithWebGoatUser
class SerializationXxeRegressionTest extends LessonTest {

  // =========================================================================
  // V-01: DTD & external entity restriction on /xxe/simple (CWE-611)
  // =========================================================================

  @Test
  void testV01SimpleXxeRejectsDoctypeDeclaration() throws Exception {
    String marker = "dtd-regression-marker-v01";
    String xmlWithDoctype =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
            + "<!DOCTYPE comment []>"
            + "<comment><text>"
            + marker
            + "</text></comment>";

    mockMvc
        .perform(post("/xxe/simple").contentType(MediaType.APPLICATION_XML).content(xmlWithDoctype))
        .andExpect(status().isOk());

    MvcResult commentsResp =
        mockMvc
            .perform(get("/xxe/comments").contentType(MediaType.APPLICATION_JSON))
            .andExpect(status().isOk())
            .andReturn();

    assertThat(commentsResp.getResponse().getContentAsString())
        .as("XML input containing DOCTYPE declaration must be rejected when SUPPORT_DTD=false")
        .doesNotContain(marker);
  }

  @Test
  void testV01LegitimateXmlCommentStillAccepted() throws Exception {
    String marker = "legitimate-xml-comment-ok";
    mockMvc
        .perform(
            post("/xxe/simple")
                .contentType(MediaType.APPLICATION_XML)
                .content("<comment><text>" + marker + "</text></comment>"))
        .andExpect(status().isOk());

    mockMvc
        .perform(get("/xxe/comments").contentType(MediaType.APPLICATION_JSON))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.[*].text").value(Matchers.hasItem(marker)));
  }

  // =========================================================================
  // V-02: Content-Type switching JSON -> XML on /xxe/content-type (CWE-611/436)
  // =========================================================================

  @Test
  void testV02ContentTypeEndpointRejectsUnexpectedXmlMediaType() throws Exception {
    String marker = "unexpected-xml-on-json-endpoint-v02";
    mockMvc
        .perform(
            post("/xxe/content-type")
                .contentType(MediaType.APPLICATION_XML)
                .content("<comment><text>" + marker + "</text></comment>"))
        .andReturn();

    MvcResult commentsResp =
        mockMvc
            .perform(get("/xxe/comments").contentType(MediaType.APPLICATION_JSON))
            .andExpect(status().isOk())
            .andReturn();

    assertThat(commentsResp.getResponse().getContentAsString())
        .as("JSON endpoint /xxe/content-type must not parse or persist application/xml bodies")
        .doesNotContain(marker);
  }

  @Test
  void testV02LegitimateJsonCommentStillAccepted() throws Exception {
    String marker = "legitimate-json-comment-ok";
    mockMvc
        .perform(
            post("/xxe/content-type")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"text\":\"" + marker + "\"}"))
        .andExpect(status().isOk());

    mockMvc
        .perform(get("/xxe/comments").contentType(MediaType.APPLICATION_JSON))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.[*].text").value(Matchers.hasItem(marker)));
  }

  // =========================================================================
  // V-03: Blind XXE DTD & external parameter entity block on /xxe/blind (CWE-611/827)
  // =========================================================================

  @Test
  void testV03BlindXxeEndpointRejectsDoctypeDeclaration() throws Exception {
    String marker = "blind-dtd-regression-marker-v03";
    String xmlWithDoctype =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
            + "<!DOCTYPE comment []>"
            + "<comment><text>"
            + marker
            + "</text></comment>";

    mockMvc
        .perform(post("/xxe/blind").contentType(MediaType.APPLICATION_XML).content(xmlWithDoctype))
        .andExpect(status().isOk());

    MvcResult commentsResp =
        mockMvc
            .perform(get("/xxe/comments").contentType(MediaType.APPLICATION_JSON))
            .andExpect(status().isOk())
            .andReturn();

    assertThat(commentsResp.getResponse().getContentAsString())
        .as("Blind XXE endpoint must disallow DOCTYPE processing completely")
        .doesNotContain(marker);
  }

  // =========================================================================
  // V-04: Java native deserialization ObjectInputFilter enforcement (CWE-502)
  // =========================================================================

  @Test
  void testV04DeserializationEndpointRejectsDisallowedClassBeforeInstantiation() throws Exception {
    HashMap<String, String> unapproved = new HashMap<>();
    unapproved.put("key", "value");
    String b64 = SerializationHelper.toString(unapproved);

    MvcResult res =
        mockMvc
            .perform(post("/InsecureDeserialization/task").param("token", b64))
            .andExpect(status().isOk())
            .andReturn();

    String body = res.getResponse().getContentAsString();
    assertThat(body)
        .as("ObjectInputFilter must reject java.util.HashMap via InvalidClassException before instantiation")
        .contains(messages.getMessage("insecure-deserialization.invalidversion"))
        .doesNotContain(messages.getMessage("insecure-deserialization.wrongobject"));
  }

  @Test
  void testV04SerializationHelperEnforcesObjectInputFilter() throws Exception {
    HashMap<String, String> unapproved = new HashMap<>();
    unapproved.put("k", "v");
    String b64 = SerializationHelper.toString(unapproved);

    assertThrows(
        InvalidClassException.class,
        () -> SerializationHelper.fromString(b64),
        "SerializationHelper.fromString must enforce an ObjectInputFilter rejecting HashMap");
  }

  // =========================================================================
  // V-05: VulnerableTaskHolder safe readObject() hardening (CWE-502/78)
  // =========================================================================

  @Test
  void testV05VulnerableTaskHolderBlocksUnsafeDeserialization() throws Exception {
    VulnerableTaskHolder holder = new VulnerableTaskHolder("audit-task", "noop");
    String b64 = SerializationHelper.toString(holder);
    byte[] raw = Base64.getDecoder().decode(b64);

    assertThrows(
        InvalidObjectException.class,
        () -> {
          try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(raw))) {
            ois.readObject();
          }
        },
        "VulnerableTaskHolder.readObject() must refuse unsafe deserialization execution");
  }

  // =========================================================================
  // V-06: XStream type allowlist enforcement on /VulnerableComponents/attack1 (CWE-502)
  // =========================================================================

  @Test
  void testV06XstreamRejectsNonAllowlistedTypeWithoutInstantiation() throws Exception {
    MvcResult res =
        mockMvc
            .perform(
                post("/VulnerableComponents/attack1")
                    .param("payload", "<java.util.HashMap/>"))
            .andExpect(status().isOk())
            .andReturn();

    String body = res.getResponse().getContentAsString();
    assertThat(body)
        .as("XStream must reject java.util.HashMap via NoTypePermission rather than instantiating and casting it")
        .doesNotContain("cannot be cast")
        .doesNotContain("ClassCastException")
        .contains("\"lessonCompleted\" : false");
  }

  @Test
  void testV06XstreamStillParsesLegitimateContactImpl() throws Exception {
    String validContact =
        "<contact><id>1</id><firstName>Alice</firstName>"
            + "<lastName>Audit</lastName><email>alice@example.local</email></contact>";

    mockMvc
        .perform(post("/VulnerableComponents/attack1").param("payload", validContact))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.feedback").value(Matchers.containsString("Alice")));
  }

  // =========================================================================
  // V-07: Stack trace suppression (CWE-209) and hardened application properties
  // =========================================================================

  @Test
  void testV07XmlEndpointsDoNotLeakStackTracesOnParseError() throws Exception {
    MvcResult r1 =
        mockMvc
            .perform(
                post("/xxe/simple").contentType(MediaType.APPLICATION_XML).content("not-valid-xml"))
            .andExpect(status().isOk())
            .andReturn();

    MvcResult r2 =
        mockMvc
            .perform(
                post("/xxe/blind").contentType(MediaType.APPLICATION_XML).content("not-valid-xml"))
            .andExpect(status().isOk())
            .andReturn();

    for (String body :
        new String[] {
          r1.getResponse().getContentAsString(), r2.getResponse().getContentAsString()
        }) {
      assertThat(body)
          .as("Error response must not expose internal JAXB/StAX exception classes or stack frames")
          .doesNotContain("UnmarshalException")
          .doesNotContain("XMLStreamException")
          .doesNotContain("org.glassfish")
          .doesNotContain("\\tat ");
    }
  }

  @Test
  void testV07ApplicationPropertiesHardened() throws Exception {
    Properties props = new Properties();
    try (var in = Files.newInputStream(Path.of("src/main/resources/application-webgoat.properties"))) {
      props.load(in);
    }
    assertThat(props.getProperty("server.error.include-stacktrace"))
        .as("Global stacktrace inclusion must be disabled")
        .isEqualTo("never");
    assertThat(props.getProperty("management.endpoints.web.exposure.include"))
        .as("Actuator must not expose env or configprops")
        .doesNotContain("env")
        .doesNotContain("configprops");
    assertThat(props.getProperty("server.ssl.key-store-password"))
        .as("Keystore password must not contain hardcoded fallback ':password'")
        .doesNotContain(":password");
  }

  // =========================================================================
  // V-08: Patched serialization & web framework dependencies in pom.xml (CWE-1104)
  // =========================================================================

  @Test
  void testV08PomXmlUsesPatchedSerializationDependencies() throws Exception {
    String pom = Files.readString(Path.of("pom.xml"));
    assertThat(pom)
        .as("Vulnerable xstream 1.4.5 (CVE-2013-7285 / CVE-2021-39144) must be upgraded")
        .doesNotContain("<xstream.version>1.4.5</xstream.version>");
    assertThat(pom)
        .as("Legacy commons-collections 3.2.1 property must be removed")
        .doesNotContain("<commons-collections.version>3.2.1</commons-collections.version>");
    assertThat(pom)
        .as("Spring Boot parent 3.4.3 with known Tomcat/Spring/Jackson CVEs must be upgraded")
        .doesNotContain("<version>3.4.3</version>");
  }

  // =========================================================================
  // HTTP method restriction on /xxe/sampledtd (Semgrep/SpotBugs CSRF hygiene)
  // =========================================================================

  @Test
  void testSampleDtdEndpointAllowsOnlyGetMethod() throws Exception {
    mockMvc
        .perform(post("/xxe/sampledtd"))
        .andExpect(status().isMethodNotAllowed());
  }
}
