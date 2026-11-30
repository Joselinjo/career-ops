# career-ops · radar en la nube

Sincronización cifrada para ejecutar un radar de empleo basado en [career-ops](https://github.com/career-ops-hq/career-ops) en una rutina programada de Claude Code.

- Los datos personales viajan solo dentro de `privado.enc`, cifrado con AES-256-GCM. La clave nunca está en el repo.
- En la nube, `node nube.mjs preparar` descifra los datos, recoge ejecuciones anteriores y monta encima el código público de career-ops (la misma versión que en local). Al terminar, `node nube.mjs subir` vuelve a cifrar y sube a la rama de la sesión.
- En local, `node local/nube-repo/nube.mjs bajar` recoge lo que ha hecho la nube y lo fusiona archivo a archivo; `subir` envía los cambios locales.

Si la clave se filtrara, se podría leer todo `privado.enc` del historial: en ese caso hay que cambiarla.
