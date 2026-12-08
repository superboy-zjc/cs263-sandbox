/**
 * @fileoverview A small Markdown renderer that builds DOM nodes.
 *
 * Model output is untrusted. Every piece of it becomes a text node or one of
 * a fixed set of elements; nothing is parsed as HTML. Links open only http
 * and https addresses, and an image is shown only when it names a file of
 * the workspace.
 */

'use strict';

const Markdown = (() => {
  const WORKSPACE_FILE = /^[a-z][a-z0-9_]*\/[A-Za-z0-9._ \/-]+$/;
  const IMAGE_SUFFIX = /\.(png|jpe?g|gif|webp)$/i;
  const INLINE_SOURCE = [
    '(`[^`\\n]+`)',                        // 1 code
    '(!\\[[^\\]\\n]*\\]\\([^)\\s]+\\))',   // 2 image
    '(\\[[^\\]\\n]+\\]\\([^)\\s]+\\))',    // 3 link
    '(\\*\\*[^*\\n]+\\*\\*)',              // 4 bold
    '(\\*[^*\\s][^*\\n]*\\*)',             // 5 italic
  ].join('|');
  const MAX_INLINE_DEPTH = 4;

  /**
   * @param {string} tag
   * @param {string=} className
   * @param {string=} text
   * @return {!HTMLElement}
   */
  function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined) {
      node.textContent = text;
    }
    return node;
  }

  /**
   * Returns the address of a workspace file for the operator's browser.
   * @param {string} name
   * @return {string}
   */
  function fileUrl(name) {
    return '/api/files/content?name=' + encodeURIComponent(name);
  }

  /**
   * Appends the inline content of one line of text to a parent node.
   * @param {!Node} parent
   * @param {string} text
   * @param {number=} depth How deeply this call is nested in emphasis.
   */
  function inline(parent, text, depth = 0) {
    if (depth >= MAX_INLINE_DEPTH) {
      parent.append(text);
      return;
    }
    let position = 0;
    // Each call scans with its own expression: a nested call must not move
    // the position of the scan that called it.
    const pattern = new RegExp(INLINE_SOURCE, 'g');
    let match;
    while ((match = pattern.exec(text)) !== null) {
      if (match.index > position) {
        parent.append(text.slice(position, match.index));
      }
      const token = match[0];
      if (match[1]) {
        parent.append(element('code', '', token.slice(1, -1)));
      } else if (match[2]) {
        const parts = /^!\[([^\]]*)\]\(([^)]+)\)$/.exec(token);
        const target = parts[2].replace(/^\.\//, '');
        if (WORKSPACE_FILE.test(target) && IMAGE_SUFFIX.test(target) &&
            !target.includes('..')) {
          const image = element('img', 'chart');
          image.alt = parts[1] || target;
          image.src = fileUrl(target) + '&t=' + Date.now();
          image.loading = 'lazy';
          parent.append(image);
        } else {
          parent.append(element('code', '', target));
        }
      } else if (match[3]) {
        const parts = /^\[([^\]]+)\]\(([^)]+)\)$/.exec(token);
        if (/^https?:\/\//i.test(parts[2])) {
          const link = element('a', '', parts[1]);
          link.href = parts[2];
          link.target = '_blank';
          link.rel = 'noopener noreferrer';
          parent.append(link);
        } else {
          parent.append(parts[1]);
        }
      } else if (match[4]) {
        const strong = element('strong');
        inline(strong, token.slice(2, -2), depth + 1);
        parent.append(strong);
      } else {
        const emphasis = element('em');
        inline(emphasis, token.slice(1, -1), depth + 1);
        parent.append(emphasis);
      }
      position = match.index + token.length;
    }
    if (position < text.length) {
      parent.append(text.slice(position));
    }
  }

  /**
   * Splits one table row into its cells.
   * @param {string} line
   * @return {!Array<string>}
   */
  function cells(line) {
    let row = line.trim();
    if (row.startsWith('|')) {
      row = row.slice(1);
    }
    if (row.endsWith('|')) {
      row = row.slice(0, -1);
    }
    return row.split('|').map((cell) => cell.trim());
  }

  /**
   * @param {!Array<string>} lines
   * @param {number} start
   * @return {{node: !HTMLElement, next: number}}
   */
  function table(lines, start) {
    const header = cells(lines[start]);
    const alignment = cells(lines[start + 1]).map((cell) => {
      if (/^:?-+:$/.test(cell)) {
        return cell.startsWith(':') ? 'center' : 'right';
      }
      return 'left';
    });
    const node = element('table', 'md-table');
    const head = node.createTHead().insertRow();
    header.forEach((text, index) => {
      const cell = element('th', 'align-' + (alignment[index] || 'left'));
      inline(cell, text);
      head.append(cell);
    });
    const body = node.createTBody();
    let index = start + 2;
    while (index < lines.length && lines[index].includes('|') &&
           lines[index].trim() !== '') {
      const row = body.insertRow();
      cells(lines[index]).forEach((text, column) => {
        const cell = element('td', 'align-' + (alignment[column] || 'left'));
        inline(cell, text);
        row.append(cell);
      });
      index += 1;
    }
    const wrapper = element('div', 'md-table-wrap');
    wrapper.append(node);
    return {node: wrapper, next: index};
  }

  /**
   * Renders Markdown text into a new element.
   * @param {string} text
   * @return {!HTMLElement}
   */
  function render(text) {
    const root = element('div', 'markdown');
    const lines = String(text).replace(/\r\n?/g, '\n').split('\n');
    let index = 0;
    while (index < lines.length) {
      const line = lines[index];
      if (line.trim() === '') {
        index += 1;
        continue;
      }
      const fence = /^\s*```/.test(line);
      if (fence) {
        const code = [];
        index += 1;
        while (index < lines.length && !/^\s*```/.test(lines[index])) {
          code.push(lines[index]);
          index += 1;
        }
        index += 1;
        const block = element('pre', 'md-code');
        block.append(element('code', '', code.join('\n')));
        root.append(block);
        continue;
      }
      const heading = /^(#{1,4})\s+(.*)$/.exec(line);
      if (heading) {
        const node = element('h' + Math.min(heading[1].length + 2, 6));
        inline(node, heading[2]);
        root.append(node);
        index += 1;
        continue;
      }
      if (line.includes('|') && index + 1 < lines.length &&
          /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/.test(
              lines[index + 1])) {
        const result = table(lines, index);
        root.append(result.node);
        index = result.next;
        continue;
      }
      const bullet = /^\s*([-*]|\d+[.)])\s+/;
      if (bullet.test(line)) {
        const ordered = /^\s*\d/.test(line);
        const list = element(ordered ? 'ol' : 'ul');
        while (index < lines.length && bullet.test(lines[index])) {
          const item = element('li');
          inline(item, lines[index].replace(bullet, ''));
          list.append(item);
          index += 1;
        }
        root.append(list);
        continue;
      }
      if (/^\s*>/.test(line)) {
        const quote = element('blockquote');
        const quoted = [];
        while (index < lines.length && /^\s*>/.test(lines[index])) {
          quoted.push(lines[index].replace(/^\s*>\s?/, ''));
          index += 1;
        }
        inline(quote, quoted.join(' '));
        root.append(quote);
        continue;
      }
      const paragraph = [];
      while (index < lines.length && lines[index].trim() !== '' &&
             !/^\s*```/.test(lines[index]) && !/^#{1,4}\s/.test(lines[index]) &&
             !bullet.test(lines[index]) && !/^\s*>/.test(lines[index])) {
        paragraph.push(lines[index]);
        index += 1;
        if (index + 1 < lines.length && lines[index].includes('|') &&
            /^\s*\|?\s*:?-{2,}/.test(lines[index + 1])) {
          break;
        }
      }
      if (paragraph.length === 0) {
        // No rule consumed this line; take it as text so the loop advances.
        paragraph.push(lines[index]);
        index += 1;
      }
      const node = element('p');
      paragraph.forEach((part, number) => {
        if (number > 0) {
          node.append(element('br'));
        }
        inline(node, part);
      });
      root.append(node);
    }
    return root;
  }

  return {render, element, fileUrl};
})();
