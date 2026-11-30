BEGIN;

-- Substituir as restrições específicas das funções 3 e 4.
ALTER TABLE modbus_operations
    DROP CONSTRAINT modbus_operations_function_code_check;

ALTER TABLE modbus_operations
    DROP CONSTRAINT modbus_operations_quantity_check;

-- Leituras suportadas pelo novo modelo.
ALTER TABLE modbus_operations
    ADD CONSTRAINT modbus_operations_function_code_check
    CHECK (function_code IN (1, 2, 3, 4));

-- A quantidade tem unidades e limites diferentes por função.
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
    );

-- Estados devolvidos pelas funções 1 e 2.
-- NULL significa que não temos estados disponíveis.
ALTER TABLE modbus_operations
    ADD COLUMN bit_values JSONB;

ALTER TABLE modbus_operations
    ADD CONSTRAINT modbus_operations_bit_values_array_check
    CHECK (
        bit_values IS NULL
        OR jsonb_typeof(bit_values) = 'array'
    );

COMMENT ON COLUMN modbus_operations.bit_values IS
    'Estados booleanos das funções 1 e 2, por ordem de endereço '
    'a partir de start_address. NULL quando indisponíveis.';

COMMENT ON COLUMN modbus_operations.quantity IS
    'Quantidade em bits para funções 1/2 e em registos para funções 3/4.';

COMMIT;
