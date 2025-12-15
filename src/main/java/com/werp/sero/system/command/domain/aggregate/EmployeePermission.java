package com.werp.sero.system.command.domain.aggregate;

import jakarta.persistence.EmbeddedId;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.NoArgsConstructor;

@Getter
@Table(name = "employee_permission")
@NoArgsConstructor
@Entity
public class EmployeePermission {
    @EmbeddedId
    private EmployeePermissionId id;
}