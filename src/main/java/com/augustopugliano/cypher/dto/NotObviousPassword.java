package com.augustopugliano.cypher.dto;

import jakarta.validation.Constraint;
import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;
import jakarta.validation.Payload;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/** Rejects passwords that are long enough but among the first guesses: sequences, repetitions, common words, own email. */
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
@Constraint(validatedBy = NotObviousPassword.Validator.class)
public @interface NotObviousPassword {
    String message() default "Password is too easy to guess";
    Class<?>[] groups() default {};
    Class<? extends Payload>[] payload() default {};

    class Validator implements ConstraintValidator<NotObviousPassword, RegisterRequest> {

        private static final int MAX_PASSWORD_LENGTH = 128;
        private static final Pattern REPEATED_BLOCK = Pattern.compile("(.{1,8}?)\\1+", Pattern.DOTALL);
        private static final Pattern NON_LETTERS_AT_ENDS = Pattern.compile("^\\P{L}+|\\P{L}+$");
        private static final Set<String> COMMON_WORDS = Set.of(
                "password", "contraseña", "contrasena", "qwerty", "admin", "administrator", "administrador",
                "welcome", "bienvenido", "letmein", "iloveyou", "changeme", "secret", "secreto", "usuario",
                "default", "football", "baseball", "princess", "sunshine", "superman", "dragon", "monkey", "argentina");
        private static final List<String> SEQUENCES = List.of(
                cyclic("1234567890"), cyclic("abcdefghijklmnopqrstuvwxyz"), cyclic("qwertyuiopasdfghjklzxcvbnm"));

        @Override
        public boolean isValid(RegisterRequest request, ConstraintValidatorContext context) {
            if (request.getPassword() == null || request.getPassword().length() > MAX_PASSWORD_LENGTH) {
                return true; // Reported by the field constraints.
            }
            String password = request.getPassword().toLowerCase(Locale.ROOT);
            if (REPEATED_BLOCK.matcher(password).matches() || isSequence(password) || containsEmail(password, request.getEmail())) {
                return false;
            }
            // "P@ssw0rd2026!" is still "password" with decorations.
            String word = undoSubstitutions(NON_LETTERS_AT_ENDS.matcher(password).replaceAll(""));
            boolean mostOfThePassword = word.length() * 2 >= password.length();
            return !COMMON_WORDS.contains(word) && !(mostOfThePassword && isSequence(word));
        }

        private static boolean containsEmail(String password, String email) {
            return email != null && !email.isBlank() && password.contains(email.toLowerCase(Locale.ROOT));
        }

        private static boolean isSequence(String text) {
            String reversed = new StringBuilder(text).reverse().toString();
            return SEQUENCES.stream().anyMatch(sequence -> sequence.contains(text) || sequence.contains(reversed));
        }

        private static String undoSubstitutions(String text) {
            return text.replace('@', 'a').replace('0', 'o').replace('3', 'e').replace('1', 'i').replace('$', 's').replace('5', 's');
        }

        private static String cyclic(String characters) {
            return characters.repeat(MAX_PASSWORD_LENGTH / characters.length() + 2);
        }
    }
}
