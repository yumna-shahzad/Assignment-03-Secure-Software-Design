package edu.nu.owaspapivulnlab.model;

import jakarta.persistence.*;

@Entity
public class Account {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    private Long ownerUserId;
    private String iban;
    private Double balance;

    // Constructors
    public Account() {}

    public Account(Long id, Long ownerUserId, String iban, Double balance) {
        this.id = id;
        this.ownerUserId = ownerUserId;
        this.iban = iban;
        this.balance = balance;
    }

    // Getters and Setters
    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }

    public Long getOwnerUserId() { return ownerUserId; }
    public void setOwnerUserId(Long ownerUserId) { this.ownerUserId = ownerUserId; }

    public String getIban() { return iban; }
    public void setIban(String iban) { this.iban = iban; }

    public Double getBalance() { return balance; }
    public void setBalance(Double balance) { this.balance = balance; }

    // Builder pattern
    public static Builder builder() {
        return new Builder();
    }

    public static class Builder {
        private Long id;
        private Long ownerUserId;
        private String iban;
        private Double balance;

        public Builder id(Long id) { this.id = id; return this; }
        public Builder ownerUserId(Long ownerUserId) { this.ownerUserId = ownerUserId; return this; }
        public Builder iban(String iban) { this.iban = iban; return this; }
        public Builder balance(Double balance) { this.balance = balance; return this; }

        public Account build() {
            return new Account(id, ownerUserId, iban, balance);
        }
    }
}
