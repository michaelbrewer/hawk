package com.acme;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class OrderControllerTest {

    private final OrderController controller = new OrderController(new OrderService());

    @Test
    void returnsOrderSummaryById() {
        OrderService.OrderSummary summary = controller.getOrder("ord-101");

        assertThat(summary.id()).isEqualTo("ord-101");
        assertThat(summary.totalCents()).isEqualTo(4200L);
        assertThat(summary.status()).isEqualTo("CONFIRMED");
    }

    // Intentional assertion-free test to exercise KEEN004.
    @Test
    void smokeCallsEndpointWithoutVerifyingResult() {
        controller.getOrder("ord-202");
    }
}
