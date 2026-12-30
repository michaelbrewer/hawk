BEGIN;

SELECT plan(2);

SELECT is(
    calculate_invoice_total(100.00, 0.08),
    108.00,
    'calculate_invoice_total adds 8% tax'
);

SELECT is(
    calculate_invoice_total(50.00, 0.00),
    50.00,
    'calculate_invoice_total handles zero tax'
);

SELECT * FROM finish();

ROLLBACK;
