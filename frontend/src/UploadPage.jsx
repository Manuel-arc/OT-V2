import { useEffect, useRef, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Container,
  LinearProgress,
  Paper,
  Stack,
  Typography,
} from "@mui/material";
import CaptureManagement from "./CaptureManagement";

const STATUS_LABELS = {
  uploading: "A enviar o ficheiro…",
  requesting: "A pedir a análise…",
  queued: "Na fila de processamento…",
  processing: "A dissecar e guardar os pacotes…",
  completed: "Análise concluída",
};

async function readResponse(response) {
  const body = await response.json().catch(() => null);

  if (!response.ok) {
    throw new Error(
      typeof body?.detail === "string"
        ? body.detail
        : `O pedido falhou: HTTP ${response.status}.`,
    );
  }

  if (!body) {
    throw new Error("A API devolveu uma resposta inesperada.");
  }

  return body;
}

export default function UploadPage() {
  const [file, setFile] = useState(null);
  const [status, setStatus] = useState("idle");
  const [error, setError] = useState("");
  const [analysis, setAnalysis] = useState(null);
  const [notice, setNotice] = useState("");

  const controllerRef = useRef(null);

  const busy = [
    "uploading",
    "requesting",
    "queued",
    "processing",
  ].includes(status);

  useEffect(() => {
    return () => controllerRef.current?.abort();
  }, []);

  function selectFile(event) {
    setFile(event.target.files?.[0] ?? null);
    setStatus("idle");
    setError("");
    setNotice("");
    setAnalysis(null);
  }

async function uploadAndAnalyze() {
    if (!file || busy) {
      return;
    }

    controllerRef.current?.abort();

    const controller = new AbortController();
    controllerRef.current = controller;

    setError("");
    setNotice("");
    setAnalysis(null);
    setStatus("uploading");

    try {
      // 1. Enviar o ficheiro.
      // O backend verifica se o conteúdo já existe.
      const form = new FormData();
      form.append("file", file);

      const uploadResponse = await fetch("/api/captures", {
        method: "POST",
        body: form,
        signal: controller.signal,
      });

      const capture = await readResponse(uploadResponse);

      if (!capture.capture_id) {
        throw new Error(
          "A resposta não contém o identificador da captura.",
        );
      }

      let analysisId = null;

      const reusableStatus = [
        "queued",
        "processing",
        "completed",
      ].includes(capture.analysis_status);

      if (
        capture.reused_existing_capture &&
        capture.analysis_id &&
        reusableStatus
      ) {
        // Não pedir outra análise.
        analysisId = capture.analysis_id;

        setNotice(
          capture.analysis_status === "completed"
            ? "Este ficheiro já existe. Foi reutilizada uma análise concluída."
            : "Este ficheiro já existe. Estamos a acompanhar a análise existente.",
        );
      } else {
        if (capture.reused_existing_capture) {
          setNotice(
            "Este ficheiro já existe. Será utilizado o original guardado para pedir uma análise.",
          );
        }

        setStatus("requesting");

        const requestResponse = await fetch(
          `/api/captures/${capture.capture_id}/analyses`,
          {
            method: "POST",
            signal: controller.signal,
          },
        );

        const job = await readResponse(requestResponse);

        if (!job.analysis_id) {
          throw new Error(
            "A resposta não contém o identificador da análise.",
          );
        }

        analysisId = job.analysis_id;
      }

      // 2. Consultar o estado.
      // Uma análise já concluída termina logo nesta consulta.
      while (!controller.signal.aborted) {
        const statusResponse = await fetch(
          `/api/analyses/${analysisId}`,
          {
            signal: controller.signal,
            cache: "no-store",
          },
        );

        const result = await readResponse(statusResponse);

        if (
          !["queued", "processing", "completed", "failed"].includes(
            result.status,
          )
        ) {
          throw new Error("Estado de análise desconhecido.");
        }

        if (controller.signal.aborted) {
          return;
        }

        setAnalysis(result);

        if (result.status === "failed") {
          throw new Error(
            result.error_message || "A análise falhou.",
          );
        }

        setStatus(result.status);

        if (result.status === "completed") {
          return;
        }

        await new Promise((resolve) => setTimeout(resolve, 2000));
      }
    } catch (err) {
      if (!controller.signal.aborted) {
        setStatus("error");
        setError(
          err.message || "Não foi possível concluir o pedido.",
        );
      }
    }
  }

  return (
    <Container maxWidth="md" sx={{ py: 4 }}>
      <Typography variant="overline" color="primary">
        OT-V2
      </Typography>

      <Typography variant="h4" fontWeight={700} sx={{ mb: 1 }}>
        Upload de capturas
      </Typography>

      <Typography color="text.secondary" sx={{ mb: 3 }}>
        Envia uma captura para dissecação e análise dos pacotes.
      </Typography>

      <Paper variant="outlined" sx={{ p: 3 }}>
        <Stack spacing={3}>
          <Box>
            <Button
              component="label"
              variant="outlined"
              disabled={busy}
            >
              Selecionar ficheiro

              <input
                hidden
                type="file"
                accept=".pcap,.pcapng,.cap"
                disabled={busy}
                onChange={selectFile}
              />
            </Button>

            <Typography
              variant="body2"
              color="text.secondary"
              sx={{ mt: 1 }}
            >
              Formatos: PCAP, PCAPNG e CAP compatível.
            </Typography>
          </Box>

          {file && (
            <Box>
              <Typography
                fontWeight={600}
                sx={{ overflowWrap: "anywhere" }}
              >
                {file.name}
              </Typography>

              <Typography variant="body2" color="text.secondary">
                {(file.size / (1024 * 1024)).toLocaleString("pt-PT", {
                  minimumFractionDigits: 2,
                  maximumFractionDigits: 2,
                })}{" "}
                MiB
              </Typography>
            </Box>
          )}

          <Button
            variant="contained"
            disabled={!file || busy || status === "completed"}
            onClick={uploadAndAnalyze}
            sx={{ alignSelf: "flex-start" }}
          >
            Enviar e analisar
          </Button>

          {busy && (
            <Box role="status" aria-live="polite">
              <Typography variant="body2" sx={{ mb: 1 }}>
                {STATUS_LABELS[status]}
              </Typography>

              <LinearProgress />

              <Typography
                variant="caption"
                color="text.secondary"
                sx={{ display: "block", mt: 1 }}
              >
                Mantém esta página aberta para acompanhar o estado.
              </Typography>
            </Box>
          )}
          
          {notice && (
            <Alert severity="info">
              {notice}
            </Alert>
          )}

          {error && (
            <Alert severity="error">
              {error}
              <Typography variant="body2" sx={{ mt: 1 }}>
                Se houve uma falha de comunicação, o ficheiro ou a análise
                podem já ter sido criados. Evita repetir o envio sem
                verificar o backend.
              </Typography>
            </Alert>
          )}

          {analysis && (
            <Typography
              variant="caption"
              color="text.secondary"
              sx={{ overflowWrap: "anywhere" }}
            >
              Analysis ID: {analysis.analysis_id}
            </Typography>
          )}

          {status === "completed" && analysis && (
            <>
              <Alert severity="success">
                Análise concluída:{" "}
                {Number(analysis.packet_count).toLocaleString("pt-PT")}{" "}
                pacotes guardados.
              </Alert>

              <Button
                component="a"
                href={`/?analysis_id=${encodeURIComponent(
                  analysis.analysis_id,
                )}`}
                variant="contained"
                sx={{ alignSelf: "flex-start" }}
              >
                Ver pacotes
              </Button>
            </>
          )}
        </Stack>
      </Paper>
      <CaptureManagement />
    </Container>
  );
}
