# Plataforma (golden path) — princípios Red Hat adaptados, custo zero

## Catálogo
`catalog-info.yaml` (formato Backstage) em cada repo: Abba Log, Aegis, Portfólio. É o embrião do portal interno (IDP) sem custo de OpenShift/Developer Hub.

## Template de novo projeto
Next.js (site) + Django/DRF (backend) + PostgreSQL + PWA quando operacional; CI (testes/lint/typecheck/build), PR com revisão independente, deploy Vercel, health endpoint, eventos de analytics governados.

## Segurança shift-down (na plataforma, não no dev)
- SCA: pip-audit/npm audit + Dependabot semanal (`.github/dependabot.yml`)
- SAST: CodeQL (Python/JS-TS) em push/PR/semanal
- SBOM SPDX gerado como artefato em cada execução (`supply-chain.yml`)
- Segredos só em env/cofre; SECURITY.md com reporte privado
- RBAC mínimo no app: Gestor/equipe, cadastro comum nunca cria Gestor, bloqueio/revogação auditados

## Observabilidade
Health `/api/v1/health/`, logs Vercel, eventos GA4/GTM por env (sem ID inventado), auditoria de ações sensíveis no banco. Próximo degrau gratuito: alertas de uptime e dashboard de erros.

## Sandbox e supervisão humana
Agentes trabalham em branch/PR/preview, nunca direto em produção; quem gera não aprova; Caio aprova merge/deploy/gasto. Aegis roda local fail-closed (sandbox do agente pessoal).

## Não adotado (custo/complexidade sem retorno agora)
OpenShift/Kubernetes, Developer Hub pago, assinatura de artefatos SLSA completa, fine-tuning. Reavaliar quando houver equipe/clientes pagantes.
