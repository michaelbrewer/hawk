package com.acme;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/orders")
public class OrderController {

    private final OrderService orderService;

    public OrderController(OrderService orderService) {
        this.orderService = orderService;
    }

    @GetMapping("/{id}")
    public OrderService.OrderSummary getOrder(@PathVariable String id) {
        return orderService.findOrder(id);
    }

    // Intentional dead helper to exercise KEEN006.
    private long legacyCalculateFee(long subtotalCents) {
        return Math.round(subtotalCents * 0.03);
    }
}
