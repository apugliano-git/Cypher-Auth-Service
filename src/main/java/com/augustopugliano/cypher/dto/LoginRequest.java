package com.augustopugliano.cypher.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public class LoginRequest {

    /** Rejects unpaired surrogates, which have no UTF-8 encoding and make the password hasher throw. */
    static final String WELL_FORMED_UNICODE = "\\P{Cs}*";

    @NotBlank
    @Email
    @Size(max = 255)
    @Pattern(regexp = WELL_FORMED_UNICODE)
    private String email;

    @NotBlank
    @Size(max = 128)
    @Pattern(regexp = WELL_FORMED_UNICODE)
    private String password;

    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }
    public String getPassword() { return password; }
    public void setPassword(String password) { this.password = password; }
}
