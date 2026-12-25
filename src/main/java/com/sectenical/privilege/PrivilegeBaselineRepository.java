package com.sectenical.privilege;

import org.springframework.data.jpa.repository.JpaRepository;
import java.util.Optional;

public interface PrivilegeBaselineRepository extends JpaRepository<PrivilegeBaseline,Long> {
    Optional<PrivilegeBaseline> findByAccount(String account);
}
