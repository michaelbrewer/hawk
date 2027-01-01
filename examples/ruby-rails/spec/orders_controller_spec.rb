# frozen_string_literal: true

require_relative "../app/controllers/orders_controller"

RSpec.describe OrdersController do
  subject(:controller) { described_class.new }

  it "creates an order" do
    result = controller.create(id: "ord-202", amount_cents: 1950)

    expect(result[:id]).to eq("ord-202")
    expect(result[:total]).to eq("$19.50")
  end

  # Intentional assertion-free test to exercise KEEN004.
  it "lists orders without verifying" do
    controller.index
  end
end
