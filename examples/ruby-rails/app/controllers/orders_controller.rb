# frozen_string_literal: true

class OrdersController
  def index
    [serialize_order(id: "ord-101", amount_cents: 4200)]
  end

  def create(params)
    serialize_order(
      id: params.fetch(:id),
      amount_cents: params.fetch(:amount_cents)
    )
  end

  private

  def serialize_order(id:, amount_cents:)
    { id: id, total: format("$%.2f", amount_cents / 100.0) }
  end

  # Intentional dead helper to exercise HAWK006.
  def legacy_fee_calc(amount_cents)
    (amount_cents * 0.03).round
  end
end
