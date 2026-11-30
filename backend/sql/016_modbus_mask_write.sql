BEGIN;

-- Acrescentar a função 22.
ALTER TABLE modbus_operations
    DROP CONSTRAINT modbus_operations_function_code_check;

ALTER TABLE modbus_operations
    ADD CONSTRAINT modbus_operations_function_code_check
    CHECK (
        function_code IN (1, 2, 3, 4, 5, 6, 15, 16, 22)
    );

-- FC22 opera sobre um único registo.
ALTER TABLE modbus_operations
    DROP CONSTRAINT modbus_operations_quantity_check;

ALTER TABLE modbus_operations
    ADD CONSTRAINT modbus_operations_quantity_check
    CHECK (
        (
            function_code IN (1, 2)
            AND quantity BETWEEN 1 AND 2000
        )
        OR
        (
            function_code IN (3, 4)
            AND quantity BETWEEN 1 AND 125
        )
        OR
        (
            function_code IN (5, 6, 22)
            AND quantity = 1
        )
        OR
        (
            function_code = 15
            AND quantity BETWEEN 1 AND 1968
        )
        OR
        (
            function_code = 16
            AND quantity BETWEEN 1 AND 123
        )
    );

-- Valores escalares de escrita continuam exclusivos de FC5/FC6.
ALTER TABLE modbus_operations
    DROP CONSTRAINT modbus_operations_write_fields_check;

ALTER TABLE modbus_operations
    ADD CONSTRAINT modbus_operations_write_fields_check
    CHECK (
        (
            function_code IN (5, 6)
            AND requested_value_raw IS NOT NULL
        )
        OR
        (
            function_code IN (1, 2, 3, 4, 15, 16, 22)
            AND requested_value_raw IS NULL
            AND echoed_value_raw IS NULL
        )
    );

-- INTEGER comporta os valores sem sinal de 16 bits.
ALTER TABLE modbus_operations
    ADD COLUMN requested_and_mask INTEGER,
    ADD COLUMN requested_or_mask INTEGER,
    ADD COLUMN echoed_mask_address INTEGER,
    ADD COLUMN echoed_and_mask INTEGER,
    ADD COLUMN echoed_or_mask INTEGER;

-- Máscaras solicitadas obrigatórias apenas em FC22.
ALTER TABLE modbus_operations
    ADD CONSTRAINT modbus_operations_requested_masks_check
    CHECK (
        CASE
            WHEN function_code = 22 THEN
                requested_and_mask IS NOT NULL
                AND requested_or_mask IS NOT NULL
                AND requested_and_mask BETWEEN 0 AND 65535
                AND requested_or_mask BETWEEN 0 AND 65535
            ELSE
                requested_and_mask IS NULL
                AND requested_or_mask IS NULL
        END
    );

-- O eco só é guardado numa resposta normal validada de FC22.
-- Exceções, ausência de resposta e casos ambíguos mantêm NULL.
ALTER TABLE modbus_operations
    ADD CONSTRAINT modbus_operations_mask_echo_check
    CHECK (
        CASE
            WHEN function_code = 22
                 AND outcome = 'normal_response'
            THEN
                response_packet_number IS NOT NULL
                AND echoed_mask_address IS NOT NULL
                AND echoed_and_mask IS NOT NULL
                AND echoed_or_mask IS NOT NULL

                AND echoed_mask_address BETWEEN 0 AND 65535
                AND echoed_and_mask BETWEEN 0 AND 65535
                AND echoed_or_mask BETWEEN 0 AND 65535

                AND echoed_mask_address = start_address
                AND echoed_and_mask = requested_and_mask
                AND echoed_or_mask = requested_or_mask
            ELSE
                echoed_mask_address IS NULL
                AND echoed_and_mask IS NULL
                AND echoed_or_mask IS NULL
        END
    );

COMMENT ON COLUMN modbus_operations.requested_and_mask IS
    'Máscara AND de 16 bits solicitada pela função 22.';

COMMENT ON COLUMN modbus_operations.requested_or_mask IS
    'Máscara OR de 16 bits solicitada pela função 22.';

COMMENT ON COLUMN modbus_operations.echoed_mask_address IS
    'Endereço ecoado numa resposta normal validada da função 22.';

COMMENT ON COLUMN modbus_operations.echoed_and_mask IS
    'Máscara AND ecoada numa resposta normal validada da função 22.';

COMMENT ON COLUMN modbus_operations.echoed_or_mask IS
    'Máscara OR ecoada numa resposta normal validada da função 22.';

COMMENT ON COLUMN modbus_operations.quantity IS
    'Bits nas funções 1/2/15, registos nas funções 3/4/16 '
    'e um elemento nas funções 5/6/22.';

COMMIT;
