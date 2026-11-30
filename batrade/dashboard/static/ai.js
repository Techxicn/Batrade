/* Recomendaciones IA en /devices/<id>.
 * Renderiza un subconjunto de Markdown sin dependencias externas.
 *
 * Seguridad: no se usa innerHTML. Cada texto del modelo entra por textContent
 * o createTextNode; las tablas y listas se construyen con createElement. Por
 * tanto un hostname, un servicio o la propia respuesta no pueden inyectar HTML.
 */
(function () {
  "use strict";

  var button = document.getElementById("ai-recommend");
  if (!button) return;
  var panel = document.getElementById("ai-panel");
  var content = document.getElementById("ai-content");
  var status = document.getElementById("ai-status");
  var tokenInput = document.querySelector('input[name="csrf"]');
  var csrf = tokenInput ? tokenInput.value : "";

  function appendInline(parent, text) {
    var parts = String(text).split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
    parts.forEach(function (part) {
      if (part.startsWith("**") && part.endsWith("**") && part.length > 4) {
        var strong = document.createElement("strong");
        strong.textContent = part.slice(2, -2);
        parent.appendChild(strong);
      } else if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
        var code = document.createElement("code");
        code.textContent = part.slice(1, -1);
        parent.appendChild(code);
      } else if (part) {
        parent.appendChild(document.createTextNode(part));
      }
    });
  }

  function splitRow(line) {
    var value = String(line).trim();
    if (value.startsWith("|")) value = value.slice(1);
    if (value.endsWith("|")) value = value.slice(0, -1);
    return value.split("|").map(function (cell) {
      return cell.trim();
    });
  }

  function isSeparator(line) {
    if (String(line).indexOf("|") === -1) return false;
    var cells = splitRow(line);
    return cells.length > 0 && cells.every(function (cell) {
      return /^:?-+:?$/.test(cell.replace(/\s/g, ""));
    });
  }

  function alignFor(cell) {
    var value = String(cell).replace(/\s/g, "");
    var left = value.charAt(0) === ":";
    var right = value.charAt(value.length - 1) === ":";
    if (left && right) return "center";
    if (right) return "right";
    return "left";
  }

  function makeCell(tag, text, align) {
    var cell = document.createElement(tag);
    appendInline(cell, text);
    if (align) cell.style.textAlign = align;
    return cell;
  }

  function renderTable(headerLine, separatorLine, rows, root) {
    var headers = splitRow(headerLine);
    var aligns = splitRow(separatorLine).map(alignFor);
    var wrapper = document.createElement("div");
    wrapper.className = "ai-table-wrap";
    var table = document.createElement("table");
    table.className = "ai-table";

    var thead = document.createElement("thead");
    var headRow = document.createElement("tr");
    headers.forEach(function (header, index) {
      headRow.appendChild(makeCell("th", header, aligns[index] || "left"));
    });
    thead.appendChild(headRow);
    table.appendChild(thead);

    var tbody = document.createElement("tbody");
    rows.forEach(function (rowLine) {
      var cells = splitRow(rowLine);
      var row = document.createElement("tr");
      headers.forEach(function (_header, index) {
        row.appendChild(makeCell("td", cells[index] || "", aligns[index] || "left"));
      });
      tbody.appendChild(row);
    });
    table.appendChild(tbody);
    wrapper.appendChild(table);
    root.appendChild(wrapper);
  }

  function renderMarkdown(text, root) {
    root.textContent = "";
    var lines = String(text || "").replace(/\r\n?/g, "\n").split("\n");
    var index = 0;
    var list = null;
    var listTag = "";
    var paragraph = [];
    var inCode = false;
    var codeLines = [];

    function closeList() {
      list = null;
      listTag = "";
    }

    function flushParagraph() {
      if (!paragraph.length) return;
      var p = document.createElement("p");
      paragraph.forEach(function (line, position) {
        if (position > 0) p.appendChild(document.createElement("br"));
        appendInline(p, line);
      });
      root.appendChild(p);
      paragraph = [];
    }

    function closeCode() {
      if (!inCode) return;
      var pre = document.createElement("pre");
      var code = document.createElement("code");
      code.textContent = codeLines.join("\n");
      pre.appendChild(code);
      root.appendChild(pre);
      inCode = false;
      codeLines = [];
    }

    while (index < lines.length) {
      var raw = lines[index];
      var trimmed = raw.trim();

      if (trimmed.startsWith("```")) {
        flushParagraph();
        closeList();
        if (inCode) closeCode();
        else {
          inCode = true;
          codeLines = [];
        }
        index += 1;
        continue;
      }
      if (inCode) {
        codeLines.push(raw);
        index += 1;
        continue;
      }
      if (!trimmed) {
        flushParagraph();
        closeList();
        index += 1;
        continue;
      }

      // Tabla: la línea actual es la cabecera y la siguiente el separador.
      if (trimmed.indexOf("|") !== -1 && index + 1 < lines.length
          && isSeparator(lines[index + 1])) {
        flushParagraph();
        closeList();
        var headerLine = trimmed;
        var separatorLine = lines[index + 1].trim();
        index += 2;
        var rows = [];
        while (index < lines.length) {
          var rowLine = lines[index].trim();
          if (!rowLine || rowLine.indexOf("|") === -1 || isSeparator(rowLine)) break;
          rows.push(rowLine);
          index += 1;
        }
        renderTable(headerLine, separatorLine, rows, root);
        continue;
      }

      var heading = trimmed.match(/^(#{1,4})\s+(.+)$/);
      if (heading) {
        flushParagraph();
        closeList();
        var h = document.createElement(heading[1].length <= 2 ? "h3" : "h4");
        appendInline(h, heading[2]);
        root.appendChild(h);
        index += 1;
        continue;
      }

      var bullet = trimmed.match(/^[-*+]\s+(.+)$/);
      if (bullet) {
        flushParagraph();
        if (listTag !== "ul") {
          closeList();
          list = document.createElement("ul");
          listTag = "ul";
          root.appendChild(list);
        }
        var li = document.createElement("li");
        appendInline(li, bullet[1]);
        list.appendChild(li);
        index += 1;
        continue;
      }

      var numbered = trimmed.match(/^\d+[.)]\s+(.+)$/);
      if (numbered) {
        flushParagraph();
        if (listTag !== "ol") {
          closeList();
          list = document.createElement("ol");
          listTag = "ol";
          root.appendChild(list);
        }
        var oli = document.createElement("li");
        appendInline(oli, numbered[1]);
        list.appendChild(oli);
        index += 1;
        continue;
      }

      if (/^---+$/.test(trimmed)) {
        flushParagraph();
        closeList();
        root.appendChild(document.createElement("hr"));
        index += 1;
        continue;
      }

      paragraph.push(trimmed);
      index += 1;
    }

    flushParagraph();
    closeList();
    closeCode();
  }

  button.addEventListener("click", function () {
    if (button.disabled) return;
    var original = button.textContent;
    button.disabled = true;
    button.classList.add("is-loading");
    button.textContent = "consultando…";
    panel.hidden = false;
    content.textContent = "";
    status.textContent = "Consultando al modelo…";
    status.className = "muted small";

    fetch(button.getAttribute("data-url"), {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "X-CSRF": csrf,
        "Accept": "application/json"
      }
    })
      .then(function (response) {
        return response.json().catch(function () {
          return { ok: false, error: "El panel devolvió una respuesta no válida." };
        }).then(function (data) {
          return { response: response, data: data };
        });
      })
      .then(function (result) {
        var data = result.data;
        if (!result.response.ok || !data.ok) {
          status.textContent = data.error || "No se pudieron generar recomendaciones.";
          status.className = "muted small error";
          return;
        }
        renderMarkdown(data.recomendacion, content);
        status.textContent = (data.provider || "") + "/" + (data.model || "") +
          " · orientativo, verificar siempre";
        status.className = "muted small";
      })
      .catch(function (error) {
        status.textContent = "No se pudo contactar con el panel: " + error.message;
        status.className = "muted small error";
      })
      .then(function () {
        button.disabled = false;
        button.classList.remove("is-loading");
        button.textContent = original;
      });
  });
})();
