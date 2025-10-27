package edu.nu.owaspapivulnlab.dto;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;

public class TransferRequestDto {
    @NotNull(message = "Amount is required")
    @Min(value = 1, message = "Amount must be positive")
    @Max(value = 10_000_000, message = "Amount exceeds maximum allowed limit")
    private Double amount;

    @NotNull(message = "Receiver account ID is required")
    private Long receiverAccountId;

    public TransferRequestDto() {}

    public TransferRequestDto(Double amount, Long receiverAccountId) {
        this.amount = amount;
        this.receiverAccountId = receiverAccountId;
    }

    public Double getAmount() {
        return amount;
    }

    public void setAmount(Double amount) {
        this.amount = amount;
    }

    public Long getReceiverAccountId() {
        return receiverAccountId;
    }

    public void setReceiverAccountId(Long receiverAccountId) {
        this.receiverAccountId = receiverAccountId;
    }
}
