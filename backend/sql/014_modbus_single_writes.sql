BEGIN;

-- Permitir as funções 1 a 6.
ALTER TABLE modbus_operations
    DROP CONSTRAINT modbus_operations_function_code_check;

ALTER TABLE modbus_operations
    ADD CONSTRAINT modbus_operations_function_code_check
    CHECK (function_code IN (1, 2, 3, 4, 5, 6));

-- Quantidade conforme o tipo de operação.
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
    );

-- INTEGER é necessário porque SMALLINT não comporta
-- todos os valores sem sinal de 16 bits.
ALTER TABLE modbus_operations
    ADD COLUMN requested_value_raw INTEGER,
    ADD COLUMN echoed_value_raw INTEGER;

ALTER TABLE modbus_operations
    ADD CONSTRAINT modbus_operations_requested_value_range_check
    CHECK (
        requested_value_raw IS NULL
        OR requested_value_raw BETWEEN 0 AND 65535
    );

ALTER TABLE modbus_operations
    ADD CONSTRAINT modbus_operations_echoed_value_range_check
    CHECK (
        echoed_value_raw IS NULL
        OR echoed_value_raw BETWEEN 0 AND 65535
    );

-- Leituras não usam os campos de escrita.
-- Escritas simples exigem o valor solicitado.
ALTER TABLE modbus_operations
    ADD CONSTRAINT modbus_operations_write_fields_check
    CHECK (
        (
            function_code IN (1, 2, 3, 4)
            AND requested_value_raw IS NULL
            AND echoed_value_raw IS NULL
        )
        OR
        (
            function_code IN (5, 6)
            AND requested_value_raw IS NOT NULL
        )
    );

-- O eco guardado representa apenas uma resposta normal
-- que tenha sido validada pelo módulo.
ALTER TABLE modbus_operations
    ADD CONSTRAINT modbus_operations_echo_response_check
    CHECK (
        echoed_value_raw IS NULL
        OR (
            function_code IN (5, 6)
            AND outcome = 'normal_response'
            AND response_packet_number IS NOT NULL
            AND echoed_value_raw = requested_value_raw
        )
    );

COMMENT ON COLUMN modbus_operations.requested_value_raw IS
    'Valor de 16 bits solicitado nas funções 5 e 6. '
    'Na função 5: 0x0000=OFF e 0xFF00=ON.';

COMMENT ON COLUMN modbus_operations.echoed_value_raw IS
    'Valor ecoado numa resposta normal validada das funções 5/6. '
    'Não comprova alteração do processo físico.';

COMMENT ON COLUMN modbus_operations.quantity IS
    'Bits nas funções 1/2, registos nas funções 3/4 '
    'e um elemento nas funções 5/6.';

COMMIT;
