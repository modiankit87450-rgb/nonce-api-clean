package com.example.nonceapi.repository;

import com.example.nonceapi.entity.NonceEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface NonceRepository extends JpaRepository<NonceEntity, Long> {

    /**
     * Find an existing device record by its device identifier.
     * Returns empty if this is a new device registration.
     */
    Optional<NonceEntity> findByDeviceId(String deviceId);
}
