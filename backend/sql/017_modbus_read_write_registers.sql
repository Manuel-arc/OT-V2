BEGIN;

-- FC23 tem dois intervalos, não um endereço/quantidade únicos.
ALTER TABLE modbus_operations
    ALTER COLUMN start_address DROP NOT NULL,
    ALTER COLUMN quantity DROP NOT NULL;

ALTER TABLE modbus_operations
    ADD COLUMN read_start_address INTEGER,
    ADD COLUMN read_quantity INTEGER,
    ADD COLUMN write_start_address INTEGER,
    ADD COLUMN write_quantity INTEGER,
    ADD COLUMN requested_write_register_values JSONB,
    ADD COLUMN returned_read_register_values JSONB;

-- Acrescentar FC23 às funções permitidas.
ALTER TABLE modbus_operations
    DROP CONSTRAINT modbus_operations_function_code_check;

ALTER TABLE modbus_operations
    ADD CONSTRAINT modbus_operations_function_code_check
    CHECK (
        function_code IN (1, 2, 3, 4, 5, 6, 15, 16, 22, 23)
    );

-- Preservar os requisitos das funções anteriores.
-- Em FC23, endereço e quantidade genéricos ficam a NULL.
ALTER TABLE modbus_operations
    DROP CONSTRAINT modbus_operations_quantity_check;

ALTER TABLE modbus_operations
    ADD CONSTRAINT modbus_operations_quantity_check
    CHECK (
        CASE
            WHEN function_code = 23 THEN
                start_address IS NULL
                AND quantity IS NULL
            ELSE
                start_address IS NOT NULL
                AND quantity IS NOT NULL
                AND (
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
                )
        END
    );

-- FC23 não utiliza os valores escalares de FC5/FC6.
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
            function_code IN (1, 2, 3, 4, 15, 16, 22, 23)
            AND requested_value_raw IS NULL
            AND echoed_value_raw IS NULL
        )
    );

-- Intervalos obrigatórios apenas na função 23.
ALTER TABLE modbus_operations
    ADD CONSTRAINT modbus_operations_fc23_ranges_check
    CHECK (
        CASE
            WHEN function_code = 23 THEN
                read_start_address IS NOT NULL
                AND read_quantity IS NOT NULL
                AND write_start_address IS NOT NULL
                AND write_quantity IS NOT NULL

                AND read_start_address BETWEEN 0 AND 65535
                AND write_start_address BETWEEN 0 AND 65535

                AND read_quantity BETWEEN 1 AND 125
                AND write_quantity BETWEEN 1 AND 121

                AND read_start_address + read_quantity <= 65536
                AND write_start_address + write_quantity <= 65536
            ELSE
                read_start_address IS NULL
                AND read_quantity IS NULL
                AND write_start_address IS NULL
                AND write_quantity IS NULL
        END
    );

-- Lista de escrita obrigatória nas operações FC23 guardadas.
ALTER TABLE modbus_operations
    ADD CONSTRAINT modbus_operations_fc23_write_values_check
    CHECK (
        CASE
            WHEN function_code = 23 THEN
                CASE
                    WHEN requested_write_register_values IS NULL
                        THEN false
                    WHEN jsonb_typeof(
                        requested_write_register_values
                    ) <> 'array'
                        THEN false
                    ELSE
                        jsonb_array_length(
                            requested_write_register_values
                        ) = write_quantity
                END
            ELSE
                requested_write_register_values IS NULL
        END
    );

-- Valores lidos apenas numa resposta normal validada.
ALTER TABLE modbus_operations
    ADD CONSTRAINT modbus_operations_fc23_read_values_check
    CHECK (
        CASE
            WHEN function_code = 23
                 AND outcome = 'normal_response'
            THEN
                response_packet_number IS NOT NULL
                AND CASE
                    WHEN returned_read_register_values IS NULL
                        THEN false
                    WHEN jsonb_typeof(
                        returned_read_register_values
                    ) <> 'array'
                        THEN false
                    ELSE
                        jsonb_array_length(
                            returned_read_register_values
                        ) = read_quantity
                END
            ELSE
                returned_read_register_values IS NULL
        END
    );

-- Evitar misturar FC23 com os campos de leitura de outras funções.
ALTER TABLE modbus_operations
    ADD CONSTRAINT modbus_operations_fc23_separate_values_check
    CHECK (
        function_code <> 23
        OR (
            bit_values IS NULL
            AND register_values IS NULL
        )
    );

COMMENT ON COLUMN modbus_operations.read_start_address IS
    'Endereço inicial da leitura solicitada em FC23.';

COMMENT ON COLUMN modbus_operations.write_start_address IS
    'Endereço inicial da escrita solicitada em FC23.';

COMMENT ON COLUMN modbus_operations.requested_write_register_values IS
    'Valores UINT16 solicitados para escrita em FC23.';

COMMENT ON COLUMN modbus_operations.returned_read_register_values IS
    'Valores UINT16 devolvidos numa resposta normal validada FC23. '
    'Não constituem um eco da lista escrita.';

COMMENT ON COLUMN modbus_operations.start_address IS
    'Endereço principal nas funções anteriores; NULL em FC23, '
    'que utiliza intervalos de leitura e escrita separados.';

COMMENT ON COLUMN modbus_operations.quantity IS
    'Quantidade conforme a função; NULL em FC23, que utiliza '
    'read_quantity e write_quantity.';

COMMIT;
