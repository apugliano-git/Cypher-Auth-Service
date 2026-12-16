package com.augustopugliano.cypher.service;

import com.augustopugliano.cypher.dto.RegisterRequest;
import com.augustopugliano.cypher.exception.UserAlreadyExistsException;
import com.augustopugliano.cypher.model.User;
import com.augustopugliano.cypher.repository.UserRepository;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Locale;
import java.util.Optional;

@Service
public class UserService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public UserService(UserRepository userRepository, PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    public static String normalizeEmail(String email) {
        return email.toLowerCase(Locale.ROOT);
    }

    /** Never merges old accounts that differ only in case: those require the exact stored spelling. */
    public Optional<User> findForLogin(String email) {
        List<User> matches = userRepository.findAllByNormalizedEmail(normalizeEmail(email));
        if (matches.size() == 1) return Optional.of(matches.getFirst());
        return matches.stream().filter(user -> user.getEmail().equals(email)).findFirst();
    }

    @Transactional
    public void register(RegisterRequest request) {
        String email = normalizeEmail(request.getEmail());
        if (!userRepository.findAllByNormalizedEmail(email).isEmpty()) {
            throw new UserAlreadyExistsException("Account already exists");
        }

        User user = new User();
        user.setEmail(email);
        user.setPasswordHash(passwordEncoder.encode(request.getPassword()));
        // role is "USER" by default and createdAt is set automatically by JPA

        try {
            userRepository.saveAndFlush(user);
        } catch (org.springframework.dao.DataIntegrityViolationException e) {
            Throwable cause = e;
            while (cause != null) {
                if (cause instanceof java.sql.SQLException sql && "23505".equals(sql.getSQLState())) {
                    throw new UserAlreadyExistsException("Account already exists");
                }
                cause = cause.getCause();
            }
            throw e;
        }
    }
}
