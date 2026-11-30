BEGIN;

-- Alargar as funções permitidas.
ALTER TABLE modbus_operations
    DROP CONSTRAINT modbus_operations_function_code_check;

ALTER TABLE modbus_operations
    ADD CONSTRAINT modbus_operations_function_code_check
    CHECK (function_code IN (1, 2, 3, 4, 5, 6, 15, 16));

-- Quantidades máximas específicas de cada função.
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
            function_code IN (5, 6)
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

-- Os campos escalares de escrita continuam exclusivos de FC5/FC6.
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
            function_code IN (1, 2, 3, 4, 15, 16)
            AND requested_value_raw IS NULL
            AND echoed_value_raw IS NULL
        )
    );

-- Listas solicitadas e eco das escritas múltiplas.
ALTER TABLE modbus_operations
    ADD COLUMN requested_bit_values JSONB,
    ADD COLUMN requested_register_values JSONB,
    ADD COLUMN echoed_start_address INTEGER,
    ADD COLUMN echoed_quantity INTEGER;

-- Exigir uma lista com o comprimento correto na função aplicável.
-- A validação do tipo de cada elemento será feita no parser.
ALTER TABLE modbus_operations
    ADD CONSTRAINT modbus_operations_requested_bits_check
    CHECK (
        CASE
            WHEN function_code = 15 THEN
                CASE
                    WHEN requested_bit_values IS NULL THEN false
                    WHEN jsonb_typeof(requested_bit_values) <> 'array'
                        THEN false
                    ELSE
                        jsonb_array_length(requested_bit_values)
                        = quantity
                END
            ELSE requested_bit_values IS NULL
        END
    );

ALTER TABLE modbus_operations
    ADD CONSTRAINT modbus_operations_requested_registers_check
    CHECK (
        CASE
            WHEN function_code = 16 THEN
                CASE
                    WHEN requested_register_values IS NULL THEN false
                    WHEN jsonb_typeof(requested_register_values) <> 'array'
                        THEN false
                    ELSE
                        jsonb_array_length(requested_register_values)
                        = quantity
                END
            ELSE requested_register_values IS NULL
        END
    );

ALTER TABLE modbus_operations
    ADD CONSTRAINT modbus_operations_echoed_address_range_check
    CHECK (
        echoed_start_address IS NULL
        OR echoed_start_address BETWEEN 0 AND 65535
    );

ALTER TABLE modbus_operations
    ADD CONSTRAINT modbus_operations_echoed_quantity_range_check
    CHECK (
        echoed_quantity IS NULL
        OR echoed_quantity BETWEEN 1 AND 1968
    );

-- Guardar o eco apenas em respostas normais validadas de FC15/FC16.
-- Os dois campos ficam preenchidos em conjunto ou ambos a NULL.
ALTER TABLE modbus_operations
    ADD CONSTRAINT modbus_operations_multiple_write_echo_check
    CHECK (
        (
            echoed_start_address IS NULL
            AND echoed_quantity IS NULL
        )
        OR
        (
            function_code IN (15, 16)
            AND echoed_start_address IS NOT NULL
            AND echoed_quantity IS NOT NULL
            AND outcome = 'normal_response'
            AND response_packet_number IS NOT NULL
            AND echoed_start_address = start_address
            AND echoed_quantity = quantity
        )
    );

COMMENT ON COLUMN modbus_operations.requested_bit_values IS
    'Estados booleanos solicitados pela função 15, '
    'a partir de start_address. Não são valores devolvidos pelo servidor.';

COMMENT ON COLUMN modbus_operations.requested_register_values IS
    'Valores UINT16 solicitados pela função 16, '
    'a partir de start_address. Não são valores devolvidos pelo servidor.';

COMMENT ON COLUMN modbus_operations.echoed_start_address IS
    'Endereço ecoado numa resposta normal validada de FC15/FC16.';

COMMENT ON COLUMN modbus_operations.echoed_quantity IS
    'Quantidade ecoada numa resposta normal validada de FC15/FC16.';

COMMENT ON COLUMN modbus_operations.quantity IS
    'Bits nas funções 1/2/15, registos nas funções 3/4/16 '
    'e um elemento nas funções 5/6.';

COMMIT;
