package com.augustopugliano.cypher.repository;

import com.augustopugliano.cypher.model.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface UserRepository extends JpaRepository<User, UUID> {
    Optional<User> findByEmail(String email);

    /** Accounts created before emails were normalized may still be stored with mixed case. */
    @Query("select u from User u where u.email = :normalized or lower(u.email) = :normalized")
    List<User> findAllByNormalizedEmail(String normalized);
}
