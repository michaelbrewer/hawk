package com.acme;

import org.springframework.stereotype.Service;

@Service
public class OrderService {

    public OrderSummary findOrder(String orderId) {
        return new OrderSummary(orderId, 4200L, "CONFIRMED");
    }

    public record OrderSummary(String id, long totalCents, String status) {}
}
