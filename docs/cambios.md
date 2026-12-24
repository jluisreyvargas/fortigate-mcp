# Aplicar cambios en el FortiGate

El modelo prepara el cambio; tú lo revisas y lo aplicas en la terminal.

```text
Tú ──► Qwen ──► plan_config ──► plan guardado en tu equipo   (token de lectura)
                                      │
Tú ◄── revisas la diferencia ◄── fortigate-mcp-apply ──► FortiGate  (token de escritura)
```

El servidor MCP nunca carga el token de escritura, así que el modelo no puede
aplicar nada aunque se lo pidas o aunque en LM Studio permitas siempre la herramienta.

## Preparación (una vez por firewall)

En la GUI:

1. **System > Admin Profiles > Create New**: perfil `mcp_escritura`, con **Read/Write**
   solo en *Network*, *Firewall*, *Security Profile*, *VPN* y *User & Device*, y **Read** en
   *System*.
2. **System > Administrators > Create New > REST API Admin**: usuario `mcp-escritor`, ese
   perfil y la IP de tu equipo con `/32` en Trusted Hosts. Copia el token.

En la terminal:

```bash
.venv/bin/fortigate-mcp-apply --set-token fg-a
```

## Uso

```bash
.venv/bin/fortigate-mcp-apply 3fa91c                          # un plan preparado por el modelo
.venv/bin/fortigate-mcp-apply --file bloque.conf --device fg-a  # un archivo tuyo, sin modelo
.venv/bin/fortigate-mcp-apply --file bloque.conf --device fg-a --show   # solo ver
.venv/bin/fortigate-mcp-apply --undo 3fa91c
.venv/bin/fortigate-mcp-apply --list
```

Para bloques largos usa `--file`: es más fiable que hacer que un modelo pequeño los copie.

## Qué se puede cambiar

Solo `set` sobre objetos nuevos o existentes de: direcciones y grupos, servicios, políticas,
interfaces VLAN, DHCP, rutas estáticas, filtros web y DNS (listas propias y perfiles), IPsec
(fases 1 y 2) y usuarios, grupos y pares de VPN.

Todo lo demás se rechaza y se hace en la consola: `system global`, administradores,
certificados, contraseñas de sistema, `delete`, `purge`, `move`…

## Protecciones

- No toca la interfaz por la que administras el equipo (solo alias, descripción y rol).
- Rechaza redes que se solapan y rutas que desvían la red de gestión.
- Comprueba los nombres de campo contra el esquema de tu propio FortiGate.
- Si algo ha cambiado desde que se hizo el plan, no lo aplica. Los planes caducan a las 24 horas.
- Relee cada cambio después de aplicarlo y, si falla, ofrece deshacer los anteriores.
- Las contraseñas se escriben como `<MARCADOR>` y se piden al aplicar. No se guardan.

## Límites

- Deshacer revierte lo que hizo el plan; no sustituye a una copia de seguridad.
- No puede recuperar una contraseña o clave anterior.
- Si un cambio te deja sin conexión, hay que deshacerlo desde la consola.
