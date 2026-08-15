import React, { useState, useEffect, useMemo, useRef } from 'react';
import {
  Heart, Users, ShoppingBag, Package, Plus, Trash2, Pencil, Check, X,
  AlertTriangle, Search, Minus, ChevronDown, ChevronUp, Snowflake, Layers,
  History, Lock, ShieldCheck, Eye, EyeOff, RotateCcw, Download, Upload, Database
} from 'lucide-react';

/* ---------------------------------------------------------
   PALETA DE MARCA — Gelato Dois Corações
--------------------------------------------------------- */
const C = {
  cream: '#FBF6EF', line: '#EEE2D3', berry: '#D6336C', berryDark: '#A61350',
  berrySoft: '#F9DCE6', mint: '#1E9C89', mintSoft: '#DBF3EE', brown: '#3A2A22',
  brownSoft: '#8C7768', amber: '#C97A0C', amberSoft: '#FBEAD1', red: '#C92A2A', redSoft: '#FBDCDC',
};

const META_KEY = 'gdc-meta-v3';
const STORAGE_KEYS = {
  clientes: 'gdc-clientes-v3', produtos: 'gdc-produtos-v3',
  vendas: 'gdc-vendas-v3', estoque: 'gdc-estoque-v3',
};
const GRUPOS = [
  { id: 'embalagens', label: 'Embalagens', unidadeFixa: 'un' },
  { id: 'gramas', label: 'Insumos (g)', unidadeFixa: 'g' },
  { id: 'unidades', label: 'Insumos (un)', unidadeFixa: 'un' },
];
const DEFAULT_ESTOQUE = {
  embalagens: [
    { id: 'emb-gelato', nome: 'Embalagem do Geladinho', quantidade: 0, unidade: 'un', minimo: 200 },
    { id: 'emb-higienica', nome: 'Embalagem Higiênica', quantidade: 0, unidade: 'un', minimo: 200 },
  ],
  gramas: [
    { id: 'choc-branco', nome: 'Chocolate Branco', quantidade: 0, unidade: 'g', minimo: 1000 },
    { id: 'choc-preto', nome: 'Chocolate Preto', quantidade: 0, unidade: 'g', minimo: 1000 },
    { id: 'leite-ninho-po', nome: 'Leite Ninho (pó)', quantidade: 0, unidade: 'g', minimo: 1000 },
  ],
  unidades: [
    { id: 'leite-condensado', nome: 'Leite Condensado', quantidade: 0, unidade: 'un', minimo: 12 },
    { id: 'leite-ninho-lata', nome: 'Creme de Leite', quantidade: 0, unidade: 'un', minimo: 6 },
  ],
  movimentos: [],
};

const PBKDF2_ITERATIONS = 150000;
const CANARY_PLAINTEXT = 'gdc-ok-v3';
const MAX_MOVIMENTOS = 300;
const MAX_PAYLOAD_CHARS = 4_000_000;
const AUTO_LOCK_MS = 10 * 60 * 1000;

/* ---------------------------------------------------------
   STORAGE ADAPTER (fallback para localStorage)
   Permite rodar fora do Zipper (dev local, Vercel, Netlify, etc.)
--------------------------------------------------------- */
if (!window.storage) {
  window.storage = {
    get: (key) => {
      try {
        const value = localStorage.getItem(key);
        return Promise.resolve(value ? { value } : null);
      } catch (e) {
        return Promise.resolve(null);
      }
    },
    set: (key, value) => {
      try {
        localStorage.setItem(key, String(value));
        return Promise.resolve(true);
      } catch (e) {
        return Promise.resolve(false);
      }
    },
    delete: (key) => {
      try {
        localStorage.removeItem(key);
        return Promise.resolve(true);
      } catch (e) {
        return Promise.resolve(false);
      }
    }
  };
}

/* ---------------------------------------------------------
   CRIPTOGRAFIA (Web Crypto API — AES-256-GCM + PBKDF2)
--------------------------------------------------------- */
function bufToB64(buf) {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}
function b64ToBuf(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes.buffer;
}
async function deriveKey(pin, saltB64) {
  const salt = new Uint8Array(b64ToBuf(saltB64));
  const enc = new TextEncoder();
  const keyMaterial = await window.crypto.subtle.importKey('raw', enc.encode(pin), { name: 'PBKDF2' }, false, ['deriveKey']);
  return window.crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    keyMaterial, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
  );
}
async function encryptData(key, obj) {
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const enc = new TextEncoder();
  const cipherBuf = await window.crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj)));
  return { iv: bufToB64(iv.buffer), data: bufToB64(cipherBuf) };
}
async function decryptData(key, payload) {
  const iv = new Uint8Array(b64ToBuf(payload.iv));
  const cipherBuf = b64ToBuf(payload.data);
  const plainBuf = await window.crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipherBuf);
  return JSON.parse(new TextDecoder().decode(plainBuf));
}

/* ---------------------------------------------------------
   HELPERS GERAIS
--------------------------------------------------------- */
function uid(prefix = 'id') {
  if (typeof crypto !== 'undefined' && crypto.randomUUID) return `${prefix}-${crypto.randomUUID()}`;
  return prefix + '-' + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
}
function round2(n) { return Math.round((Number(n) + Number.EPSILON) * 100) / 100; }
function parseNumberBR(str) {
  if (str == null) return NaN;
  let s = String(str).trim().replace(/\s/g, '');
  if (s.includes(',') && s.includes('.')) s = s.replace(/\./g, '').replace(',', '.');
  else if (s.includes(',')) s = s.replace(',', '.');
  return parseFloat(s);
}
function formatBRL(v) { return (Number(v) || 0).toLocaleString('pt-BR', { style: 'currency', currency: 'BRL' }); }
function todayISO() { return new Date().toISOString().slice(0, 10); }
function nowISO() { return new Date().toISOString(); }
function formatDateBR(iso) { if (!iso) return ''; const [y, m, d] = iso.slice(0, 10).split('-'); return `${d}/${m}/${y}`; }
function currentMonthKey() { return new Date().toISOString().slice(0, 7); }
function deepClone(x) { return JSON.parse(JSON.stringify(x)); }

function getAllStockItemsFlat(estoque) {
  const out = [];
  GRUPOS.forEach(g => (estoque[g.id] || []).forEach(item => out.push({ ...item, grupo: g.id })));
  return out;
}
function hydrateEstoque(loaded) {
  if (!loaded || typeof loaded !== 'object') return deepClone(DEFAULT_ESTOQUE);
  const out = {};
  GRUPOS.forEach(g => { out[g.id] = Array.isArray(loaded[g.id]) ? loaded[g.id] : deepClone(DEFAULT_ESTOQUE[g.id]); });
  out.movimentos = Array.isArray(loaded.movimentos) ? loaded.movimentos : [];
  return out;
}
function trimMovimentos(lista) { return lista.slice(0, MAX_MOVIMENTOS); }

/* ---------------------------------------------------------
   LÓGICA DE NEGÓCIO PURA (estoque)
--------------------------------------------------------- */
function aplicarConsumoVenda(estoque, receita, qtdVendida, data) {
  const novoEstoque = { ...estoque };
  const novosMovimentos = [];
  const avisos = [];
  (receita || []).forEach(r => {
    const lista = (novoEstoque[r.grupo] || []).map(item => {
      if (item.id !== r.itemId) return item;
      const consumo = round2(r.quantidade * qtdVendida);
      const novaQtd = round2(item.quantidade - consumo);
      if (novaQtd < 0) avisos.push(`${item.nome} ficou negativo (${novaQtd} ${item.unidade}). Confira o estoque real.`);
      novosMovimentos.push({ id: uid('mov'), grupo: r.grupo, itemId: item.id, itemNome: item.nome, tipo: 'saida', quantidade: consumo, motivo: 'Venda', data, criadoEm: nowISO() });
      return { ...item, quantidade: novaQtd };
    });
    novoEstoque[r.grupo] = lista;
  });
  novoEstoque.movimentos = trimMovimentos([...novosMovimentos, ...(novoEstoque.movimentos || [])]);
  return { novoEstoque, avisos };
}
function reverterConsumoVenda(estoque, receita, qtdVendida, data) {
  const novoEstoque = { ...estoque };
  const novosMovimentos = [];
  (receita || []).forEach(r => {
    const lista = (novoEstoque[r.grupo] || []).map(item => {
      if (item.id !== r.itemId) return item;
      const devolucao = round2(r.quantidade * qtdVendida);
      const novaQtd = round2(item.quantidade + devolucao);
      novosMovimentos.push({ id: uid('mov'), grupo: r.grupo, itemId: item.id, itemNome: item.nome, tipo: 'entrada', quantidade: devolucao, motivo: 'Estorno de venda', data, criadoEm: nowISO() });
      return { ...item, quantidade: novaQtd };
    });
    novoEstoque[r.grupo] = lista;
  });
  novoEstoque.movimentos = trimMovimentos([...novosMovimentos, ...(novoEstoque.movimentos || [])]);
  return novoEstoque;
}
function registrarMovimento(estoque, grupo, itemId, tipo, quantidade, motivo, data) {
  const novoEstoque = { ...estoque };
  const item = (estoque[grupo] || []).find(i => i.id === itemId);
  const lista = (novoEstoque[grupo] || []).map(i => {
    if (i.id !== itemId) return i;
    const delta = tipo === 'entrada' ? quantidade : -quantidade;
    return { ...i, quantidade: Math.max(0, round2(i.quantidade + delta)) };
  });
  novoEstoque[grupo] = lista;
  novoEstoque.movimentos = trimMovimentos([
    { id: uid('mov'), grupo, itemId, itemNome: item?.nome || '', tipo, quantidade, motivo, data, criadoEm: nowISO() },
    ...(novoEstoque.movimentos || []),
  ]);
  return novoEstoque;
}
function itemEmUsoPor(produtos, grupo, itemId) {
  return produtos.filter(p => (p.receita || []).some(r => r.grupo === grupo && r.itemId === itemId)).map(p => p.nome);
}

/* ===========================================================
   APP
=========================================================== */
export default function App() {
  const [phase, setPhase] = useState('checking');
  const [meta, setMeta] = useState(null);
  const [cryptoKey, setCryptoKey] = useState(null);
  const [tab, setTab] = useState('clientes');
  const [clientes, setClientes] = useState([]);
  const [produtos, setProdutos] = useState([]);
  const [vendas, setVendas] = useState([]);
  const [estoque, setEstoque] = useState(DEFAULT_ESTOQUE);
  const [toast, setToast] = useState(null);
  const [confirm, setConfirm] = useState(null);
  const [busy, setBusy] = useState(false);
  const [showBackup, setShowBackup] = useState(false);
  const autoLockTimer = useRef(null);

  useEffect(() => { checkSupportAndMeta(); }, []);

  async function checkSupportAndMeta() {
    if (!window.crypto || !window.crypto.subtle) { setPhase('unsupported'); return; }
    try {
      const m = await window.storage.get(META_KEY);
      if (m) { setMeta(JSON.parse(m.value)); setPhase('locked'); }
      else setPhase('setup');
    } catch (e) { setPhase('setup'); }
  }

  function showToast(msg) { setToast(msg); setTimeout(() => setToast(null), 2800); }
  function requestConfirm(message, onConfirm) { setConfirm({ message, onConfirm }); }

  /* ---------- Criptografia / sessão ---------- */
  async function persistEncryptedWithKey(key, storageKey, value) {
    try {
      const payload = await encryptData(key, value);
      const str = JSON.stringify(payload);
      if (str.length > MAX_PAYLOAD_CHARS) showToast('Aviso: os dados estão ficando grandes — limpe o histórico antigo em Estoque.');
      const r = await window.storage.set(storageKey, str);
      return !!r;
    } catch (e) { return false; }
  }
  async function persistEncrypted(storageKey, value) {
    if (!cryptoKey) return false;
    const ok = await persistEncryptedWithKey(cryptoKey, storageKey, value);
    if (!ok) showToast('Erro ao salvar. Verifique a conexão e tente novamente.');
    return ok;
  }
  async function safeGetDecrypt(key, storageKey, fallback) {
    try {
      const r = await window.storage.get(storageKey);
      if (!r) return fallback;
      const payload = JSON.parse(r.value);
      return await decryptData(key, payload);
    } catch (e) { return fallback; }
  }
  async function loadAllEncrypted(key) {
    const [c, p, v, es] = await Promise.all([
      safeGetDecrypt(key, STORAGE_KEYS.clientes, []),
      safeGetDecrypt(key, STORAGE_KEYS.produtos, []),
      safeGetDecrypt(key, STORAGE_KEYS.vendas, []),
      safeGetDecrypt(key, STORAGE_KEYS.estoque, DEFAULT_ESTOQUE),
    ]);
    setClientes(Array.isArray(c) ? c : []);
    setProdutos(Array.isArray(p) ? p : []);
    setVendas(Array.isArray(v) ? v : []);
    setEstoque(hydrateEstoque(es));
  }

  async function handleSetupPin(pin) {
    setBusy(true);
    const salt = window.crypto.getRandomValues(new Uint8Array(16));
    const saltB64 = bufToB64(salt.buffer);
    const key = await deriveKey(pin, saltB64);
    const canary = await encryptData(key, { check: CANARY_PLAINTEXT });
    const metaObj = { salt: saltB64, canary, criadoEm: nowISO() };
    await window.storage.set(META_KEY, JSON.stringify(metaObj));
    await Promise.all([
      persistEncryptedWithKey(key, STORAGE_KEYS.clientes, []),
      persistEncryptedWithKey(key, STORAGE_KEYS.produtos, []),
      persistEncryptedWithKey(key, STORAGE_KEYS.vendas, []),
      persistEncryptedWithKey(key, STORAGE_KEYS.estoque, DEFAULT_ESTOQUE),
    ]);
    setMeta(metaObj); setCryptoKey(key);
    setClientes([]); setProdutos([]); setVendas([]); setEstoque(DEFAULT_ESTOQUE);
    setBusy(false); setPhase('unlocked');
  }

  async function handleUnlock(pin) {
    setBusy(true);
    try {
      const key = await deriveKey(pin, meta.salt);
      const check = await decryptData(key, meta.canary);
      if (check.check !== CANARY_PLAINTEXT) throw new Error('PIN incorreto');
      setCryptoKey(key);
      await loadAllEncrypted(key);
      setPhase('unlocked');
      return true;
    } catch (e) {
      return false;
    } finally { setBusy(false); }
  }

  function handleLock() {
    setCryptoKey(null);
    setClientes([]); setProdutos([]); setVendas([]); setEstoque(DEFAULT_ESTOQUE);
    setPhase('locked');
  }

  async function handleResetAll() {
    setBusy(true);
    try { await window.storage.delete(META_KEY); } catch (e) {}
    for (const k of Object.values(STORAGE_KEYS)) { try { await window.storage.delete(k); } catch (e) {} }
    setMeta(null); setCryptoKey(null);
    setClientes([]); setProdutos([]); setVendas([]); setEstoque(DEFAULT_ESTOQUE);
    setBusy(false); setPhase('setup');
  }

  /* ---------- Backup e Restauração ---------- */
  async function exportBackup() {
    try {
      const dados = {
        clientes: await safeGetDecrypt(cryptoKey, STORAGE_KEYS.clientes, []),
        produtos: await safeGetDecrypt(cryptoKey, STORAGE_KEYS.produtos, []),
        vendas: await safeGetDecrypt(cryptoKey, STORAGE_KEYS.vendas, []),
        estoque: await safeGetDecrypt(cryptoKey, STORAGE_KEYS.estoque, DEFAULT_ESTOQUE),
        exportadoEm: nowISO(),
        versao: '3.0'
      };
      const blob = new Blob([JSON.stringify(dados, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `backup-gelato-${todayISO()}.json`;
      a.click();
      URL.revokeObjectURL(url);
      showToast('Backup exportado com sucesso!');
    } catch (e) {
      showToast('Erro ao exportar backup.');
    }
  }

  async function importBackup(file) {
    try {
      const text = await file.text();
      const dados = JSON.parse(text);
      
      if (!dados.clientes || !dados.produtos || !dados.vendas || !dados.estoque) {
        showToast('Arquivo de backup inválido.');
        return false;
      }

      const confirmar = window.confirm('Importar backup? Isso substituirá todos os dados atuais.');
      if (!confirmar) return false;

      setBusy(true);
      const ok = await salvarComRollback(
        [
          [setClientes, clientes, dados.clientes],
          [setProdutos, produtos, dados.produtos],
          [setVendas, vendas, dados.vendas],
          [setEstoque, estoque, hydrateEstoque(dados.estoque)]
        ],
        [
          [STORAGE_KEYS.clientes, dados.clientes],
          [STORAGE_KEYS.produtos, dados.produtos],
          [STORAGE_KEYS.vendas, dados.vendas],
          [STORAGE_KEYS.estoque, hydrateEstoque(dados.estoque)]
        ]
      );
      setBusy(false);
      
      if (ok) {
        showToast('Backup restaurado com sucesso!');
        return true;
      }
      return false;
    } catch (e) {
      showToast('Erro ao importar backup. Verifique se o arquivo é válido.');
      return false;
    }
  }

  /* Auto-bloqueio por inatividade */
  useEffect(() => {
    if (phase !== 'unlocked') return;
    function resetTimer() {
      if (autoLockTimer.current) clearTimeout(autoLockTimer.current);
      autoLockTimer.current = setTimeout(() => { handleLock(); }, AUTO_LOCK_MS);
    }
    resetTimer();
    window.addEventListener('click', resetTimer);
    window.addEventListener('keydown', resetTimer);
    return () => {
      window.removeEventListener('click', resetTimer);
      window.removeEventListener('keydown', resetTimer);
      if (autoLockTimer.current) clearTimeout(autoLockTimer.current);
    };
  }, [phase]);

  /* ---------- Transações de negócio ---------- */
  async function salvarComRollback(setters, storageOps) {
    setters.forEach(([setFn, , next]) => setFn(next));
    const results = await Promise.all(storageOps.map(([key, val]) => persistEncrypted(key, val)));
    const ok = results.every(Boolean);
    if (!ok) {
      setters.forEach(([setFn, prev]) => setFn(prev));
      showToast('Não foi possível salvar. Nada foi alterado — tente novamente.');
    }
    return ok;
  }

  async function criarOuEditarCliente(cliente, editingId) {
    const prev = clientes;
    const next = editingId ? clientes.map(c => c.id === editingId ? { ...c, ...cliente } : c) : [...clientes, { id: uid('cli'), ...cliente }];
    setBusy(true);
    const ok = await salvarComRollback([[setClientes, prev, next]], [[STORAGE_KEYS.clientes, next]]);
    setBusy(false);
    if (ok) showToast(editingId ? 'Cliente atualizado.' : 'Cliente adicionado.');
  }
  async function excluirCliente(id) {
    const prev = clientes; const next = clientes.filter(c => c.id !== id);
    setBusy(true);
    const ok = await salvarComRollback([[setClientes, prev, next]], [[STORAGE_KEYS.clientes, next]]);
    setBusy(false);
    if (ok) showToast('Cliente removido.');
  }

  async function criarOuEditarProduto(produto, editingId) {
    const prev = produtos;
    const next = editingId ? produtos.map(p => p.id === editingId ? { ...p, ...produto } : p) : [...produtos, { id: uid('prod'), ...produto }];
    setBusy(true);
    const ok = await salvarComRollback([[setProdutos, prev, next]], [[STORAGE_KEYS.produtos, next]]);
    setBusy(false);
    if (ok) showToast(editingId ? 'Produto atualizado.' : 'Produto adicionado.');
  }
  async function excluirProduto(id) {
    const prev = produtos; const next = produtos.filter(p => p.id !== id);
    setBusy(true);
    const ok = await salvarComRollback([[setProdutos, prev, next]], [[STORAGE_KEYS.produtos, next]]);
    setBusy(false);
    if (ok) showToast('Produto removido.');
  }

  async function registrarVenda({ clienteId, clienteNome, produtoId, produtoNome, quantidade, precoUnitario, data, receita, formaPagamento, dataPagamento }) {
    if (busy) return false;
    const novaVenda = { 
      id: uid('ven'), clienteId, clienteNome, produtoId, produtoNome, 
      quantidade, precoUnitario, total: round2(quantidade * precoUnitario), 
      data, criadoEm: nowISO(),
      formaPagamento: formaPagamento || 'dinheiro', // NOVO: forma de pagamento
      dataPagamento: dataPagamento || data          // NOVO: data de pagamento
    };
    const { novoEstoque, avisos } = aplicarConsumoVenda(estoque, receita, quantidade, data);
    const prevVendas = vendas, nextVendas = [novaVenda, ...vendas];
    const prevEstoque = estoque;
    setBusy(true);
    const ok = await salvarComRollback(
      [[setVendas, prevVendas, nextVendas], [setEstoque, prevEstoque, novoEstoque]],
      [[STORAGE_KEYS.vendas, nextVendas], [STORAGE_KEYS.estoque, novoEstoque]]
    );
    setBusy(false);
    if (ok) showToast(avisos.length ? `Venda registrada, mas: ${avisos[0]}` : 'Venda registrada e estoque atualizado.');
    return ok;
  }

  async function estornarVenda(venda, produto) {
    if (busy) return;
    const prevVendas = vendas, nextVendas = vendas.filter(v => v.id !== venda.id);
    const prevEstoque = estoque;
    const nextEstoque = produto && produto.receita?.length
      ? reverterConsumoVenda(estoque, produto.receita, venda.quantidade, todayISO())
      : estoque;
    setBusy(true);
    const ok = await salvarComRollback(
      [[setVendas, prevVendas, nextVendas], [setEstoque, prevEstoque, nextEstoque]],
      [[STORAGE_KEYS.vendas, nextVendas], [STORAGE_KEYS.estoque, nextEstoque]]
    );
    setBusy(false);
    if (ok) {
      showToast(produto ? 'Venda estornada e estoque devolvido.' : 'Venda excluída. Produto original não existe mais — ajuste o estoque manualmente se necessário.');
    }
  }

  async function mutarEstoque(nextEstoque, successMsg) {
    if (busy) return false;
    const prev = estoque;
    setBusy(true);
    const ok = await salvarComRollback([[setEstoque, prev, nextEstoque]], [[STORAGE_KEYS.estoque, nextEstoque]]);
    setBusy(false);
    if (ok && successMsg) showToast(successMsg);
    return ok;
  }
  async function ajusteRapido(grupo, item, delta) {
    const step = item.unidade === 'g' ? 100 : 1;
    const qtd = Math.abs(delta * step);
    const tipo = delta > 0 ? 'entrada' : 'saida';
    await mutarEstoque(registrarMovimento(estoque, grupo, item.id, tipo, qtd, 'Ajuste rápido', todayISO()));
  }
  async function registrarEntrada(grupo, item, qtd, motivo) {
    await mutarEstoque(registrarMovimento(estoque, grupo, item.id, 'entrada', qtd, motivo || 'Compra', todayISO()), 'Entrada registrada.');
  }
  async function criarItemEstoque(grupo, nome, minimo, unidade) {
    const novo = { id: uid('item'), nome, quantidade: 0, unidade, minimo };
    const next = { ...estoque, [grupo]: [...estoque[grupo], novo] };
    await mutarEstoque(next, 'Item adicionado ao estoque.');
  }
  async function excluirItemEstoque(grupo, item) {
    const emUsoPor = itemEmUsoPor(produtos, grupo, item.id);
    if (emUsoPor.length > 0) {
      showToast(`Não é possível excluir: usado na receita de ${emUsoPor.join(', ')}.`);
      return;
    }
    const next = { ...estoque, [grupo]: estoque[grupo].filter(i => i.id !== item.id) };
    await mutarEstoque(next, 'Item removido do estoque.');
  }

  const clientesById = useMemo(() => { const m = {}; clientes.forEach(c => { m[c.id] = c; }); return m; }, [clientes]);
  const produtosById = useMemo(() => { const m = {}; produtos.forEach(p => { m[p.id] = p; }); return m; }, [produtos]);

  /* ---------- Telas de bloqueio / setup ---------- */
  if (phase === 'checking') return <CenteredMsg text="Carregando..." />;
  if (phase === 'unsupported') return <UnsupportedScreen />;
  if (phase === 'setup') return <SetupPinScreen onSetup={handleSetupPin} busy={busy} />;
  if (phase === 'locked') return <UnlockScreen onUnlock={handleUnlock} onReset={handleResetAll} busy={busy} />;

  return (
    <div style={{ fontFamily: 'Nunito, sans-serif', background: C.cream, minHeight: '100vh', color: C.brown }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Baloo+2:wght@600;700;800&family=Nunito:wght@400;600;700;800&display=swap');
        * { box-sizing: border-box; }
        input, select { font-family: 'Nunito', sans-serif; }
        input:focus, select:focus, button:focus-visible { outline: 2px solid ${C.mint}; outline-offset: 1px; }
        ::placeholder { color: ${C.brownSoft}; opacity: 0.6; }
        button:disabled { opacity: 0.55; cursor: not-allowed; }
      `}</style>
      <div style={{ maxWidth: 480, margin: '0 auto', minHeight: '100vh', display: 'flex', flexDirection: 'column', position: 'relative' }}>
        <Header onLock={handleLock} onBackup={() => setShowBackup(true)} />
        <div style={{ flex: 1, padding: '14px 14px 92px 14px' }}>
          {tab === 'clientes' && (
            <ClientesTab clientes={clientes} produtos={produtos} showToast={showToast} requestConfirm={requestConfirm}
              onSave={criarOuEditarCliente} onDelete={excluirCliente} busy={busy} />
          )}
          {tab === 'produtos' && (
            <ProdutosTab produtos={produtos} estoque={estoque} showToast={showToast} requestConfirm={requestConfirm}
              onSave={criarOuEditarProduto} onDelete={excluirProduto} busy={busy} />
          )}
          {tab === 'vendas' && (
            <VendasTab clientes={clientes} clientesById={clientesById} produtos={produtos} produtosById={produtosById}
              vendas={vendas} showToast={showToast} requestConfirm={requestConfirm}
              onRegistrar={registrarVenda} onEstornar={estornarVenda} busy={busy} />
          )}
          {tab === 'estoque' && (
            <EstoqueTab estoque={estoque} produtos={produtos} showToast={showToast} requestConfirm={requestConfirm}
              onAjusteRapido={ajusteRapido} onEntrada={registrarEntrada}
              onCriarItem={criarItemEstoque} onExcluirItem={excluirItemEstoque} busy={busy} />
          )}
        </div>
        <BottomNav tab={tab} setTab={setTab} />
        {toast && <Toast text={toast} />}
        {confirm && <ConfirmModal message={confirm.message} onCancel={() => setConfirm(null)} onConfirm={() => { confirm.onConfirm(); setConfirm(null); }} />}
        {showBackup && (
          <BackupModal 
            onClose={() => setShowBackup(false)} 
            onExport={exportBackup} 
            onImport={importBackup} 
          />
        )}
      </div>
    </div>
  );
}

/* ---------------------------------------------------------
   TELAS DE BLOQUEIO
--------------------------------------------------------- */
function CenteredMsg({ text }) {
  return (
    <div style={{ background: C.cream, minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', fontFamily: 'Nunito, sans-serif' }}>
      <div style={{ textAlign: 'center', color: C.brownSoft }}>
        <Heart size={28} color={C.berry} fill={C.berry} style={{ marginBottom: 8 }} />
        <div>{text}</div>
      </div>
    </div>
  );
}
function UnsupportedScreen() {
  return (
    <div style={{ background: C.cream, minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 24, fontFamily: 'Nunito, sans-serif' }}>
      <div style={{ textAlign: 'center', maxWidth: 320 }}>
        <AlertTriangle size={28} color={C.red} style={{ marginBottom: 10 }} />
        <div style={{ fontWeight: 800, marginBottom: 6 }}>Navegador sem suporte a criptografia</div>
        <div style={{ fontSize: 13, color: C.brownSoft }}>Este app precisa da Web Crypto API (conexão https + navegador atualizado) para proteger seus dados. Abra em um navegador mais recente.</div>
      </div>
    </div>
  );
}
function LockShell({ children }) {
  return (
    <div style={{ fontFamily: 'Nunito, sans-serif', background: `linear-gradient(160deg, ${C.berry}, ${C.berryDark})`, minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 24 }}>
      <style>{`@import url('https://fonts.googleapis.com/css2?family=Baloo+2:wght@700;800&family=Nunito:wght@600;700;800&display=swap');`}</style>
      <div style={{ background: '#fff', borderRadius: 20, padding: 26, width: '100%', maxWidth: 340, boxShadow: '0 12px 30px rgba(0,0,0,0.25)' }}>
        <div style={{ display: 'flex', justifyContent: 'center', marginBottom: 12 }}>
          <div style={{ width: 52, height: 52, borderRadius: 16, background: C.berrySoft, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
            <Lock size={24} color={C.berry} />
          </div>
        </div>
        <div style={{ textAlign: 'center', fontFamily: 'Baloo 2, sans-serif', fontWeight: 800, fontSize: 18, color: C.brown, marginBottom: 4 }}>
          Gelato Dois Corações
        </div>
        {children}
      </div>
    </div>
  );
}
function PinInput({ value, onChange, placeholder }) {
  const [show, setShow] = useState(false);
  return (
    <div style={{ position: 'relative' }}>
      <input
        type={show ? 'text' : 'password'} inputMode="numeric" value={value} onChange={e => onChange(e.target.value)}
        placeholder={placeholder} maxLength={12} style={inputStyle({ paddingRight: 38, letterSpacing: 2, textAlign: 'center', fontWeight: 800 })}
      />
      <button type="button" onClick={() => setShow(s => !s)} aria-label={show ? 'Ocultar PIN' : 'Mostrar PIN'}
        style={{ position: 'absolute', right: 8, top: 9, background: 'none', border: 'none', cursor: 'pointer', color: C.brownSoft }}>
        {show ? <EyeOff size={16} /> : <Eye size={16} />}
      </button>
    </div>
  );
}
function SetupPinScreen({ onSetup, busy }) {
  const [pin, setPin] = useState('');
  const [pin2, setPin2] = useState('');
  const [error, setError] = useState('');
  function handleSubmit() {
    if (pin.length < 4) { setError('Use pelo menos 4 dígitos.'); return; }
    if (pin !== pin2) { setError('Os PINs não coincidem.'); return; }
    setError('');
    onSetup(pin);
  }
  return (
    <LockShell>
      <div style={{ textAlign: 'center', fontSize: 12.5, color: C.brownSoft, fontWeight: 600, marginBottom: 16 }}>
        Crie um PIN para proteger os dados deste app com criptografia (AES-256).
      </div>
      <FieldLabel>Novo PIN (mín. 4 dígitos)</FieldLabel>
      <PinInput value={pin} onChange={setPin} placeholder="••••" />
      <FieldLabel>Confirme o PIN</FieldLabel>
      <PinInput value={pin2} onChange={setPin2} placeholder="••••" />
      {error && <div style={{ color: C.red, fontSize: 12, fontWeight: 700, marginBottom: 8 }}>{error}</div>}
      <div style={{ background: C.amberSoft, borderRadius: 10, padding: 10, fontSize: 11.5, color: C.amber, fontWeight: 700, marginBottom: 12, display: 'flex', gap: 6 }}>
        <AlertTriangle size={14} style={{ flexShrink: 0, marginTop: 1 }} />
        <span>Anote este PIN em local seguro. Não existe recuperação — sem ele, os dados ficam permanentemente ilegíveis.</span>
      </div>
      <button onClick={handleSubmit} disabled={busy} style={primaryBtnStyle({ width: '100%', height: 44, borderRadius: 10 })}>
        <ShieldCheck size={16} /> {busy ? 'Configurando...' : 'Criar PIN e começar'}
      </button>
    </LockShell>
  );
}
function UnlockScreen({ onUnlock, onReset, busy }) {
  const [pin, setPin] = useState('');
  const [error, setError] = useState('');
  const [confirmReset, setConfirmReset] = useState(false);
  const [resetText, setResetText] = useState('');

  async function handleSubmit() {
    setError('');
    const ok = await onUnlock(pin);
    if (!ok) setError('PIN incorreto. Tente novamente.');
  }
  useEffect(() => {
    function onKey(e) { if (e.key === 'Enter') handleSubmit(); }
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pin]);

  return (
    <LockShell>
      <div style={{ textAlign: 'center', fontSize: 12.5, color: C.brownSoft, fontWeight: 600, marginBottom: 16 }}>Digite seu PIN para desbloquear</div>
      <PinInput value={pin} onChange={setPin} placeholder="••••" />
      {error && <div style={{ color: C.red, fontSize: 12, fontWeight: 700, marginBottom: 8 }}>{error}</div>}
      <button onClick={handleSubmit} disabled={busy} style={primaryBtnStyle({ width: '100%', height: 44, borderRadius: 10, marginBottom: 10 })}>
        <Lock size={16} /> {busy ? 'Verificando...' : 'Desbloquear'}
      </button>

      {!confirmReset ? (
        <button onClick={() => setConfirmReset(true)} style={{ width: '100%', background: 'none', border: 'none', color: C.brownSoft, fontSize: 11.5, fontWeight: 700, cursor: 'pointer', textDecoration: 'underline' }}>
          Esqueci meu PIN
        </button>
      ) : (
        <div style={{ background: C.redSoft, borderRadius: 10, padding: 10, marginTop: 6 }}>
          <div style={{ fontSize: 11.5, color: C.red, fontWeight: 700, marginBottom: 8 }}>
            Sem o PIN não há como recuperar os dados. Isso vai apagar tudo permanentemente. Digite APAGAR para confirmar.
          </div>
          <input value={resetText} onChange={e => setResetText(e.target.value)} placeholder="APAGAR" style={inputStyle({ marginBottom: 8 })} />
          <div style={{ display: 'flex', gap: 6 }}>
            <button onClick={() => { setConfirmReset(false); setResetText(''); }} style={ghostBtnStyle({ flex: 1, height: 36, borderRadius: 9, fontSize: 12 })}>Cancelar</button>
            <button
              disabled={resetText !== 'APAGAR'}
              onClick={onReset}
              style={{ ...primaryBtnStyle({ flex: 1, height: 36, borderRadius: 9, fontSize: 12 }), background: C.red }}
            >
              <RotateCcw size={13} /> Apagar tudo
            </button>
          </div>
        </div>
      )}
    </LockShell>
  );
}

/* ---------------------------------------------------------
   HEADER / NAV / TOAST / MODAL
--------------------------------------------------------- */
function Header({ onLock, onBackup }) {
  return (
    <div style={{ background: `linear-gradient(135deg, ${C.berry} 0%, ${C.berryDark} 100%)`, padding: '20px 18px 22px 18px', borderBottomLeftRadius: 24, borderBottomRightRadius: 24, boxShadow: '0 4px 14px rgba(166,19,80,0.25)' }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <div style={{ width: 42, height: 42, borderRadius: 14, background: 'rgba(255,255,255,0.18)', display: 'flex', alignItems: 'center', justifyContent: 'center', position: 'relative', flexShrink: 0 }}>
            <Heart size={16} color="#fff" fill="#fff" style={{ position: 'absolute', left: 8, top: 9, transform: 'rotate(-14deg)' }} />
            <Heart size={16} color="#fff" fill="#fff" style={{ position: 'absolute', right: 8, top: 9, transform: 'rotate(14deg)' }} />
            <Snowflake size={14} color={C.berryDark} style={{ position: 'absolute', bottom: 6 }} />
          </div>
          <div>
            <div style={{ fontFamily: 'Baloo 2, sans-serif', fontWeight: 800, fontSize: 19, color: '#fff', lineHeight: 1.1 }}>Gelato Dois Corações</div>
            <div style={{ fontSize: 12, color: 'rgba(255,255,255,0.85)', fontWeight: 600 }}>Dados protegidos por PIN</div>
          </div>
        </div>
        <div style={{ display: 'flex', gap: 6 }}>
          <button onClick={onBackup} aria-label="Backup" title="Backup" style={{ background: 'rgba(255,255,255,0.18)', border: 'none', borderRadius: 10, width: 36, height: 36, display: 'flex', alignItems: 'center', justifyContent: 'center', cursor: 'pointer' }}>
            <Database size={16} color="#fff" />
          </button>
          <button onClick={onLock} aria-label="Bloquear app" title="Bloquear app" style={{ background: 'rgba(255,255,255,0.18)', border: 'none', borderRadius: 10, width: 36, height: 36, display: 'flex', alignItems: 'center', justifyContent: 'center', cursor: 'pointer' }}>
            <Lock size={16} color="#fff" />
          </button>
        </div>
      </div>
    </div>
  );
}
function BottomNav({ tab, setTab }) {
  const items = [
    { id: 'clientes', label: 'Clientes', icon: Users }, { id: 'produtos', label: 'Produtos', icon: Layers },
    { id: 'vendas', label: 'Vendas', icon: ShoppingBag }, { id: 'estoque', label: 'Estoque', icon: Package },
  ];
  return (
    <div style={{ position: 'fixed', bottom: 0, left: '50%', transform: 'translateX(-50%)', width: '100%', maxWidth: 480, background: '#fff', borderTop: `1px solid ${C.line}`, display: 'flex', padding: '7px 6px calc(env(safe-area-inset-bottom, 0px) + 7px) 6px', boxShadow: '0 -4px 16px rgba(0,0,0,0.06)', zIndex: 40 }}>
      {items.map(item => {
        const Icon = item.icon; const active = tab === item.id;
        return (
          <button key={item.id} onClick={() => setTab(item.id)} aria-label={item.label} style={{ flex: 1, background: 'none', border: 'none', display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 2, padding: '6px 0', cursor: 'pointer', color: active ? C.berry : C.brownSoft }}>
            <Icon size={19} strokeWidth={active ? 2.6 : 2} />
            <span style={{ fontSize: 10.5, fontWeight: active ? 800 : 600 }}>{item.label}</span>
          </button>
        );
      })}
    </div>
  );
}
function Toast({ text }) {
  return (
    <div role="status" style={{ position: 'fixed', bottom: 78, left: '50%', transform: 'translateX(-50%)', background: C.brown, color: '#fff', padding: '10px 18px', borderRadius: 999, fontSize: 13, fontWeight: 700, boxShadow: '0 6px 18px rgba(0,0,0,0.2)', zIndex: 50, maxWidth: '90%', textAlign: 'center' }}>
      {text}
    </div>
  );
}
function ConfirmModal({ message, onCancel, onConfirm }) {
  useEffect(() => {
    function onKey(e) { if (e.key === 'Escape') onCancel(); }
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onCancel]);
  return (
    <div role="dialog" aria-modal="true" style={{ position: 'fixed', inset: 0, background: 'rgba(58,42,34,0.45)', zIndex: 100, display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 24 }}>
      <div style={{ background: '#fff', borderRadius: 16, padding: 20, maxWidth: 340, width: '100%' }}>
        <div style={{ display: 'flex', gap: 8, alignItems: 'flex-start', marginBottom: 14 }}>
          <AlertTriangle size={20} color={C.red} style={{ flexShrink: 0, marginTop: 1 }} />
          <div style={{ fontSize: 14, fontWeight: 700, color: C.brown }}>{message}</div>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button autoFocus onClick={onCancel} style={ghostBtnStyle({ flex: 1, height: 40, borderRadius: 10 })}>Cancelar</button>
          <button onClick={onConfirm} style={{ ...primaryBtnStyle({ flex: 1, height: 40, borderRadius: 10 }), background: C.red }}>Confirmar</button>
        </div>
      </div>
    </div>
  );
}

/* ---------------------------------------------------------
   ABA CLIENTES
--------------------------------------------------------- */
function ClientesTab({ clientes, produtos, showToast, requestConfirm, onSave, onDelete, busy }) {
  const [search, setSearch] = useState('');
  const [showForm, setShowForm] = useState(false);
  const [editingId, setEditingId] = useState(null);
  const [nome, setNome] = useState('');
  const [telefone, setTelefone] = useState('');
  const [precos, setPrecos] = useState({});

  function resetForm() { setNome(''); setTelefone(''); setPrecos({}); setEditingId(null); setShowForm(false); }
  function startEdit(c) {
    setEditingId(c.id); setNome(c.nome); setTelefone(c.telefone || '');
    const p = {}; produtos.forEach(pr => { p[pr.id] = c.precosPersonalizados?.[pr.id] != null ? String(c.precosPersonalizados[pr.id]) : ''; });
    setPrecos(p); setShowForm(true);
  }
  function handleSave() {
    const nomeTrim = nome.trim();
    if (!nomeTrim) { showToast('Informe o nome do cliente.'); return; }
    const precosPersonalizados = {};
    Object.entries(precos).forEach(([pid, val]) => {
      if (val !== '' && val != null) { const n = parseNumberBR(val); if (!isNaN(n) && n >= 0) precosPersonalizados[pid] = n; }
    });
    onSave({ nome: nomeTrim, telefone: telefone.trim(), precosPersonalizados }, editingId);
    resetForm();
  }
  function handleDelete(c) {
    requestConfirm(`Excluir o cliente "${c.nome}"? Vendas já registradas não serão apagadas.`, () => onDelete(c.id));
  }

  const filtered = clientes.filter(c => c.nome.toLowerCase().includes(search.toLowerCase())).sort((a, b) => a.nome.localeCompare(b.nome, 'pt-BR'));

  return (
    <div>
      <SectionTitle title="Clientes" subtitle={`${clientes.length} cadastrado(s)`} />
      <div style={{ display: 'flex', gap: 8, marginBottom: 12 }}>
        <div style={{ flex: 1, position: 'relative' }}>
          <Search size={16} color={C.brownSoft} style={{ position: 'absolute', left: 12, top: 12 }} />
          <input value={search} onChange={e => setSearch(e.target.value)} placeholder="Buscar cliente..." aria-label="Buscar cliente" style={inputStyle({ paddingLeft: 34 })} />
        </div>
        <button onClick={() => { setShowForm(v => !v); if (showForm) resetForm(); }} aria-label="Novo cliente" style={primaryBtnStyle()}><Plus size={18} /></button>
      </div>

      {showForm && (
        <div style={cardStyle({ marginBottom: 14, border: `1.5px solid ${C.berrySoft}` })}>
          <FieldLabel>Nome do cliente</FieldLabel>
          <input value={nome} onChange={e => setNome(e.target.value)} placeholder="Ex: Mercadinho da Ana" style={inputStyle()} />
          <FieldLabel>Telefone (opcional)</FieldLabel>
          <input value={telefone} onChange={e => setTelefone(e.target.value)} placeholder="Ex: (61) 99999-0000" style={inputStyle()} />

          {/* Preço personalizado por cliente */}
          {produtos.length === 0 ? (
            <div style={{ fontSize: 12, color: C.brownSoft, marginBottom: 8, fontWeight: 600 }}>
              Cadastre produtos na aba "Produtos" para definir preços por sabor.
            </div>
          ) : (
            <>
              <FieldLabel>Preço combinado por produto (opcional)</FieldLabel>
              {produtos.map(p => (
                <div key={p.id} style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8 }}>
                  <span style={{ flex: 1, fontSize: 13, fontWeight: 700 }}>{p.nome}</span>
                  <input
                    value={precos[p.id] || ''}
                    onChange={e => setPrecos({ ...precos, [p.id]: e.target.value })}
                    placeholder={formatBRL(p.precoPadrao)}
                    inputMode="decimal"
                    style={{ ...inputStyle(), width: 100, marginBottom: 0 }}
                  />
                </div>
              ))}
            </>
          )}

          <div style={{ display: 'flex', gap: 8, marginTop: 8 }}>
            <button onClick={handleSave} disabled={busy} style={primaryBtnStyle({ flex: 1, height: 42, borderRadius: 10 })}><Check size={16} /> Salvar</button>
            <button onClick={resetForm} style={ghostBtnStyle({ flex: 1, height: 42, borderRadius: 10 })}><X size={16} /> Cancelar</button>
          </div>
        </div>
      )}

      {filtered.length === 0 && <EmptyState text={clientes.length === 0 ? 'Nenhum cliente cadastrado ainda. Toque em "+" para começar.' : 'Nenhum cliente encontrado com esse nome.'} />}

      <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
        {filtered.map(c => {
          const qtdPrecos = Object.keys(c.precosPersonalizados || {}).length;
          return (
            <div key={c.id} style={cardStyle()}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                <div>
                  <div style={{ fontWeight: 800, fontSize: 15 }}>{c.nome}</div>
                  {c.telefone && <div style={{ fontSize: 12, color: C.brownSoft, marginTop: 2 }}>{c.telefone}</div>}
                </div>
                <div style={{ display: 'flex', gap: 4 }}>
                  <IconBtn onClick={() => startEdit(c)} label={`Editar ${c.nome}`}><Pencil size={15} /></IconBtn>
                  <IconBtn onClick={() => handleDelete(c)} danger label={`Excluir ${c.nome}`}><Trash2 size={15} /></IconBtn>
                </div>
              </div>
              <div style={{ marginTop: 8, fontSize: 12, color: C.brownSoft, fontWeight: 700 }}>
                {qtdPrecos > 0 ? `${qtdPrecos} preço(s) combinado(s) por produto` : 'Usa o preço padrão de cada produto'}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

/* ---------------------------------------------------------
   ABA PRODUTOS
--------------------------------------------------------- */
function ProdutosTab({ produtos, estoque, showToast, requestConfirm, onSave, onDelete, busy }) {
  const [showForm, setShowForm] = useState(false);
  const [editingId, setEditingId] = useState(null);
  const [nome, setNome] = useState('');
  const [precoPadrao, setPrecoPadrao] = useState('');
  const [receita, setReceita] = useState([]);
  const stockFlat = getAllStockItemsFlat(estoque);

  function resetForm() { setNome(''); setPrecoPadrao(''); setReceita([]); setEditingId(null); setShowForm(false); }
  function startEdit(p) {
    setEditingId(p.id); setNome(p.nome); setPrecoPadrao(String(p.precoPadrao));
    setReceita((p.receita || []).map(r => ({ ...r, quantidade: String(r.quantidade) }))); setShowForm(true);
  }
  function addReceitaLinha() {
    if (stockFlat.length === 0) { showToast('Cadastre itens de estoque primeiro.'); return; }
    setReceita([...receita, { grupo: stockFlat[0].grupo, itemId: stockFlat[0].id, quantidade: '' }]);
  }
  function updateReceitaLinha(idx, patch) { setReceita(receita.map((r, i) => i === idx ? { ...r, ...patch } : r)); }
  function removeReceitaLinha(idx) { setReceita(receita.filter((_, i) => i !== idx)); }

  function handleSave() {
    const nomeTrim = nome.trim();
    const precoNum = parseNumberBR(precoPadrao);
    if (!nomeTrim) { showToast('Informe o nome do produto.'); return; }
    if (isNaN(precoNum) || precoNum < 0) { showToast('Informe um preço padrão válido.'); return; }
    const receitaFinal = [];
    for (const r of receita) {
      const q = parseNumberBR(r.quantidade);
      if (isNaN(q) || q <= 0) { showToast('Toda linha da receita precisa de quantidade maior que zero.'); return; }
      receitaFinal.push({ grupo: r.grupo, itemId: r.itemId, quantidade: q });
    }
    onSave({ nome: nomeTrim, precoPadrao: precoNum, receita: receitaFinal }, editingId);
    resetForm();
  }
  function handleDelete(p) {
    requestConfirm(`Excluir o produto "${p.nome}"? Vendas já registradas não serão apagadas.`, () => onDelete(p.id));
  }

  return (
    <div>
      <SectionTitle title="Produtos" subtitle="Sabores e ficha técnica" />
      <button onClick={() => { setShowForm(v => !v); if (showForm) resetForm(); }} style={primaryBtnStyle({ width: '100%', height: 42, borderRadius: 10, marginBottom: 14 })}>
        <Plus size={16} /> {showForm ? 'Fechar' : 'Novo produto'}
      </button>
      {showForm && (
        <div style={cardStyle({ marginBottom: 14, border: `1.5px solid ${C.berrySoft}` })}>
          <FieldLabel>Nome do produto / sabor</FieldLabel>
          <input value={nome} onChange={e => setNome(e.target.value)} placeholder="Ex: Geladinho Leite Ninho" style={inputStyle()} />
          <FieldLabel>Preço padrão de venda (por unidade)</FieldLabel>
          <input value={precoPadrao} onChange={e => setPrecoPadrao(e.target.value)} placeholder="Ex: 3,50" inputMode="decimal" style={inputStyle()} />
          <FieldLabel>Receita (consumo de estoque por unidade vendida)</FieldLabel>
          {receita.map((r, idx) => (
            <div key={idx} style={{ display: 'flex', gap: 6, alignItems: 'center', marginBottom: 6 }}>
              <select value={`${r.grupo}:${r.itemId}`} onChange={e => { const [grupo, itemId] = e.target.value.split(':'); updateReceitaLinha(idx, { grupo, itemId }); }} style={{ ...inputStyle(), marginBottom: 0, flex: 1.4, fontSize: 12.5 }}>
                {stockFlat.map(item => <option key={`${item.grupo}:${item.id}`} value={`${item.grupo}:${item.id}`}>{item.nome}</option>)}
              </select>
              <input value={r.quantidade} onChange={e => updateReceitaLinha(idx, { quantidade: e.target.value })} placeholder="Qtd" inputMode="decimal" style={{ ...inputStyle(), marginBottom: 0, width: 70 }} />
              <IconBtn onClick={() => removeReceitaLinha(idx)} danger label="Remover ingrediente"><Trash2 size={14} /></IconBtn>
            </div>
          ))}
          <button onClick={addReceitaLinha} style={ghostBtnStyle({ width: '100%', height: 36, borderRadius: 9, fontSize: 12, marginBottom: 10, marginTop: 4 })}><Plus size={14} /> Adicionar ingrediente/embalagem</button>
          <div style={{ display: 'flex', gap: 8 }}>
            <button onClick={handleSave} disabled={busy} style={primaryBtnStyle({ flex: 1, height: 42, borderRadius: 10 })}><Check size={16} /> Salvar</button>
            <button onClick={resetForm} style={ghostBtnStyle({ flex: 1, height: 42, borderRadius: 10 })}><X size={16} /> Cancelar</button>
          </div>
        </div>
      )}
      {produtos.length === 0 && <EmptyState text='Nenhum produto cadastrado. Sem produto e receita, o app não sabe o que descontar do estoque a cada venda.' />}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
        {produtos.map(p => (
          <div key={p.id} style={cardStyle()}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
              <div>
                <div style={{ fontWeight: 800, fontSize: 15 }}>{p.nome}</div>
                <div style={{ fontSize: 12, color: C.brownSoft, marginTop: 2 }}>{(p.receita || []).length} item(ns) na receita</div>
              </div>
              <div style={{ display: 'flex', gap: 4 }}>
                <IconBtn onClick={() => startEdit(p)} label={`Editar ${p.nome}`}><Pencil size={15} /></IconBtn>
                <IconBtn onClick={() => handleDelete(p)} danger label={`Excluir ${p.nome}`}><Trash2 size={15} /></IconBtn>
              </div>
            </div>
            <div style={{ marginTop: 8, display: 'inline-flex', background: C.mintSoft, color: C.mint, fontWeight: 800, fontSize: 13, padding: '4px 10px', borderRadius: 999 }}>{formatBRL(p.precoPadrao)} / unidade</div>
          </div>
        ))}
      </div>
    </div>
  );
}

/* ---------------------------------------------------------
   ABA VENDAS (com pagamento e exportação)
--------------------------------------------------------- */
function VendasTab({ clientes, clientesById, produtos, produtosById, vendas, showToast, requestConfirm, onRegistrar, onEstornar, busy }) {
  const [clienteId, setClienteId] = useState('');
  const [produtoId, setProdutoId] = useState('');
  const [quantidade, setQuantidade] = useState('');
  const [precoManual, setPrecoManual] = useState('');
  const [data, setData] = useState(todayISO());
  const [filtroMes, setFiltroMes] = useState(currentMonthKey());
  // NOVO: estado para forma de pagamento e data de pagamento
  const [formaPagamento, setFormaPagamento] = useState('dinheiro');
  const [dataPagamento, setDataPagamento] = useState(todayISO());

  const produto = produtoId ? produtosById[produtoId] : null;
  const cliente = clienteId ? clientesById[clienteId] : null;
  const precoSugerido = useMemo(() => {
    if (!produto) return 0;
    const override = cliente?.precosPersonalizados?.[produtoId];
    return override != null ? override : produto.precoPadrao;
  }, [produto, cliente, produtoId]);
  useEffect(() => { setPrecoManual(precoSugerido ? String(precoSugerido) : ''); }, [precoSugerido]);

  const precoUsado = parseNumberBR(precoManual) || 0;
  const totalPreview = round2(precoUsado * (parseNumberBR(quantidade) || 0));

  async function handleAdd() {
    const qtdNum = parseNumberBR(quantidade);
    if (!clienteId) { showToast('Selecione um cliente.'); return; }
    if (!produtoId) { showToast('Selecione um produto.'); return; }
    if (isNaN(qtdNum) || qtdNum <= 0) { showToast('Informe uma quantidade válida.'); return; }
    if (isNaN(precoUsado) || precoUsado < 0) { showToast('Informe um preço válido.'); return; }
    const ok = await onRegistrar({ 
      clienteId, clienteNome: cliente.nome, produtoId, produtoNome: produto.nome, 
      quantidade: qtdNum, precoUnitario: precoUsado, data, receita: produto.receita,
      formaPagamento, dataPagamento
    });
    if (ok) setQuantidade('');
  }

  function handleEstornar(v) {
    requestConfirm(`Estornar a venda de ${v.quantidade} un. de "${v.produtoNome}" para "${v.clienteNome}"? O estoque consumido será devolvido.`, () => onEstornar(v, produtosById[v.produtoId]));
  }

  // NOVO: exportar relatório CSV do mês filtrado
  function exportarRelatorioCSV() {
    if (vendasFiltradas.length === 0) {
      showToast('Nenhuma venda neste mês para exportar.');
      return;
    }
    const linhas = [
      ['Data', 'Cliente', 'Produto', 'Quantidade', 'Preco Unitario', 'Total', 'Forma Pagamento', 'Data Pagamento']
    ];
    vendasFiltradas.forEach(v => {
      linhas.push([
        formatDateBR(v.data),
        v.clienteNome,
        v.produtoNome,
        v.quantidade,
        formatBRL(v.precoUnitario),
        formatBRL(v.total),
        v.formaPagamento || 'dinheiro',
        v.dataPagamento ? formatDateBR(v.dataPagamento) : formatDateBR(v.data)
      ]);
    });
    // Total
    const totalGeral = vendasFiltradas.reduce((s, v) => s + v.total, 0);
    linhas.push(['', '', '', '', 'TOTAL', formatBRL(totalGeral), '', '']);

    const csv = linhas.map(l => l.join(';')).join('\n');
    const blob = new Blob(['\uFEFF' + csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `relatorio-vendas-${filtroMes}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const vendasFiltradas = useMemo(() => vendas.filter(v => v.data.slice(0, 7) === filtroMes).sort((a, b) => b.data.localeCompare(a.data)), [vendas, filtroMes]);
  const totalMes = vendasFiltradas.reduce((s, v) => s + v.total, 0);
  const qtdMes = vendasFiltradas.reduce((s, v) => s + v.quantidade, 0);
  const mesesDisponiveis = useMemo(() => { const set = new Set(vendas.map(v => v.data.slice(0, 7))); set.add(currentMonthKey()); return Array.from(set).sort().reverse(); }, [vendas]);
  const semCadastroBase = clientes.length === 0 || produtos.length === 0;

  return (
    <div>
      <SectionTitle title="Vendas" subtitle="Cada venda desconta o estoque automaticamente" />
      {semCadastroBase ? (
        <EmptyState text='Cadastre pelo menos 1 cliente e 1 produto com receita antes de lançar vendas.' />
      ) : (
        <>
          <div style={cardStyle({ marginBottom: 14, border: `1.5px solid ${C.berrySoft}` })}>
            <FieldLabel>Cliente</FieldLabel>
            <select value={clienteId} onChange={e => setClienteId(e.target.value)} style={inputStyle()}>
              <option value="">Selecione um cliente</option>
              {clientes.map(c => <option key={c.id} value={c.id}>{c.nome}</option>)}
            </select>
            <FieldLabel>Produto</FieldLabel>
            <select value={produtoId} onChange={e => setProdutoId(e.target.value)} style={inputStyle()}>
              <option value="">Selecione um produto</option>
              {produtos.map(p => <option key={p.id} value={p.id}>{p.nome}</option>)}
            </select>
            <div style={{ display: 'flex', gap: 8 }}>
              <div style={{ flex: 1 }}><FieldLabel>Quantidade</FieldLabel><input value={quantidade} onChange={e => setQuantidade(e.target.value)} placeholder="Ex: 50" inputMode="decimal" style={inputStyle()} /></div>
              <div style={{ flex: 1 }}><FieldLabel>Data da venda</FieldLabel><input type="date" value={data} onChange={e => setData(e.target.value)} style={inputStyle()} /></div>
            </div>
            {produtoId && (<><FieldLabel>Preço nesta venda (editável)</FieldLabel><input value={precoManual} onChange={e => setPrecoManual(e.target.value)} inputMode="decimal" style={inputStyle()} /></>)}

            {/* NOVO: Forma de pagamento e data de pagamento */}
            <div style={{ display: 'flex', gap: 8 }}>
              <div style={{ flex: 1 }}>
                <FieldLabel>Forma de pagamento</FieldLabel>
                <select value={formaPagamento} onChange={e => setFormaPagamento(e.target.value)} style={inputStyle()}>
                  <option value="dinheiro">Dinheiro</option>
                  <option value="pix">Pix</option>
                  <option value="boleto">Boleto</option>
                  <option value="consignado">Consignado</option>
                </select>
              </div>
              <div style={{ flex: 1 }}>
                <FieldLabel>Data de pagamento</FieldLabel>
                <input type="date" value={dataPagamento} onChange={e => setDataPagamento(e.target.value)} style={inputStyle()} />
              </div>
            </div>

            {produtoId && (
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', background: C.mintSoft, borderRadius: 10, padding: '8px 12px', marginBottom: 10 }}>
                <span style={{ fontSize: 12, color: C.brownSoft, fontWeight: 700 }}>{formatBRL(precoUsado)} × {quantidade || 0}</span>
                <span style={{ fontWeight: 800, color: C.mint, fontSize: 15 }}>{formatBRL(totalPreview)}</span>
              </div>
            )}
            <button onClick={handleAdd} disabled={busy} style={primaryBtnStyle({ width: '100%', height: 42, borderRadius: 10 })}><Plus size={16} /> {busy ? 'Salvando...' : 'Registrar venda'}</button>
          </div>

          {/* Controles de histórico e exportação */}
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 10 }}>
            <div style={{ fontWeight: 800, fontSize: 14 }}>Histórico</div>
            <div style={{ display: 'flex', gap: 6 }}>
              <select value={filtroMes} onChange={e => setFiltroMes(e.target.value)} style={{ ...inputStyle(), width: 'auto', padding: '6px 10px', fontSize: 12, marginBottom: 0 }}>
                {mesesDisponiveis.map(m => <option key={m} value={m}>{new Date(m + '-02').toLocaleDateString('pt-BR', { month: 'long', year: 'numeric' })}</option>)}
              </select>
              <button onClick={exportarRelatorioCSV} style={{ ...ghostBtnStyle({ height: 36, borderRadius: 9, fontSize: 12 }), whiteSpace: 'nowrap' }}>
                <Download size={13} /> Exportar CSV
              </button>
            </div>
          </div>

          <div style={{ display: 'flex', gap: 8, marginBottom: 12 }}>
            <StatChip label="Qtd. vendida" value={qtdMes} color={C.mint} bg={C.mintSoft} />
            <StatChip label="Total do mês" value={formatBRL(totalMes)} color={C.berry} bg={C.berrySoft} />
          </div>
          {vendasFiltradas.length === 0 && <EmptyState text="Nenhuma venda registrada neste mês." />}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {vendasFiltradas.map(v => (
              <div key={v.id} style={cardStyle()}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                  <div>
                    <div style={{ fontWeight: 800, fontSize: 14 }}>{v.clienteNome}</div>
                    <div style={{ fontSize: 12, color: C.brownSoft, marginTop: 2 }}>{v.produtoNome} · {formatDateBR(v.data)}</div>
                    {/* NOVO: mostrar forma de pagamento e data de pagamento */}
                    <div style={{ fontSize: 11, color: C.brownSoft, marginTop: 2 }}>
                      💰 {v.formaPagamento || 'dinheiro'}
                      {v.dataPagamento && ` · Pago em ${formatDateBR(v.dataPagamento)}`}
                    </div>
                  </div>
                  <IconBtn onClick={() => handleEstornar(v)} danger label={`Estornar venda de ${v.clienteNome}`}><Trash2 size={15} /></IconBtn>
                </div>
                <div style={{ display: 'flex', gap: 16, marginTop: 8, fontSize: 12, color: C.brownSoft, fontWeight: 700 }}>
                  <span>Qtd: <b style={{ color: C.brown }}>{v.quantidade}</b></span>
                  <span>Preço un.: <b style={{ color: C.brown }}>{formatBRL(v.precoUnitario)}</b></span>
                </div>
                <div style={{ marginTop: 8, display: 'inline-flex', fontWeight: 800, fontSize: 14, color: '#fff', background: C.berry, padding: '4px 12px', borderRadius: 999 }}>{formatBRL(v.total)}</div>
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  );
}

/* ---------------------------------------------------------
   ABA ESTOQUE
--------------------------------------------------------- */
function EstoqueTab({ estoque, produtos, showToast, requestConfirm, onAjusteRapido, onEntrada, onCriarItem, onExcluirItem, busy }) {
  const [sub, setSub] = useState('embalagens');
  const grupoInfo = GRUPOS.find(g => g.id === sub);
  return (
    <div>
      <SectionTitle title="Estoque" subtitle="Toda alteração fica registrada no histórico" />
      <div style={{ display: 'flex', gap: 6, marginBottom: 14, background: '#fff', padding: 4, borderRadius: 12, border: `1px solid ${C.line}` }}>
        {GRUPOS.map(t => (
          <button key={t.id} onClick={() => setSub(t.id)} style={{ flex: 1, border: 'none', borderRadius: 9, padding: '8px 4px', cursor: 'pointer', fontSize: 12, fontWeight: 800, background: sub === t.id ? C.berry : 'transparent', color: sub === t.id ? '#fff' : C.brownSoft }}>{t.label}</button>
        ))}
      </div>
      <StockGroup grupo={sub} grupoInfo={grupoInfo} items={estoque[sub]} estoque={estoque} produtos={produtos}
        onAjusteRapido={onAjusteRapido} onEntrada={onEntrada} onCriarItem={onCriarItem} onExcluirItem={onExcluirItem}
        requestConfirm={requestConfirm} showToast={showToast} busy={busy} />
    </div>
  );
}
function StockGroup({ grupo, grupoInfo, items, estoque, produtos, onAjusteRapido, onEntrada, onCriarItem, onExcluirItem, requestConfirm, showToast, busy }) {
  const [entradaAbertaId, setEntradaAbertaId] = useState(null);
  const [entradaQtd, setEntradaQtd] = useState('');
  const [entradaMotivo, setEntradaMotivo] = useState('Compra');
  const [historicoAbertoId, setHistoricoAbertoId] = useState(null);
  const [showNovoItem, setShowNovoItem] = useState(false);
  const [novoNome, setNovoNome] = useState('');
  const [novoMinimo, setNovoMinimo] = useState('');

  function abrirEntrada(item) { setEntradaAbertaId(item.id); setEntradaQtd(''); setEntradaMotivo('Compra'); }
  function confirmarEntrada(item) {
    const qtd = parseNumberBR(entradaQtd);
    if (isNaN(qtd) || qtd <= 0) { showToast('Informe uma quantidade válida.'); return; }
    onEntrada(grupo, item, qtd, entradaMotivo || 'Compra');
    setEntradaAbertaId(null);
  }
  function handleNovoItem() {
    const nomeTrim = novoNome.trim();
    const minimoNum = parseNumberBR(novoMinimo);
    if (!nomeTrim) { showToast('Informe o nome do item.'); return; }
    if (isNaN(minimoNum) || minimoNum < 0) { showToast('Informe um valor mínimo válido.'); return; }
    onCriarItem(grupo, nomeTrim, minimoNum, grupoInfo.unidadeFixa);
    setNovoNome(''); setNovoMinimo(''); setShowNovoItem(false);
  }
  function handleExcluirItem(item) {
    requestConfirm(`Excluir "${item.nome}" do estoque? Essa ação não pode ser desfeita.`, () => onExcluirItem(grupo, item));
  }
  const movimentosPorItem = (itemId) => (estoque.movimentos || []).filter(m => m.itemId === itemId).slice(0, 5);

  return (
    <div>
      <button onClick={() => setShowNovoItem(v => !v)} style={ghostBtnStyle({ width: '100%', height: 38, borderRadius: 10, fontSize: 12.5, marginBottom: 10 })}>
        <Plus size={14} /> {showNovoItem ? 'Fechar' : 'Novo item neste grupo'}
      </button>
      {showNovoItem && (
        <div style={cardStyle({ marginBottom: 12, border: `1.5px solid ${C.berrySoft}` })}>
          <FieldLabel>Nome do item</FieldLabel>
          <input value={novoNome} onChange={e => setNovoNome(e.target.value)} placeholder="Ex: Granulado colorido" style={inputStyle()} />
          <FieldLabel>Estoque mínimo de alerta ({grupoInfo.unidadeFixa})</FieldLabel>
          <input value={novoMinimo} onChange={e => setNovoMinimo(e.target.value)} placeholder="Ex: 500" inputMode="decimal" style={inputStyle()} />
          <div style={{ display: 'flex', gap: 8 }}>
            <button onClick={handleNovoItem} disabled={busy} style={primaryBtnStyle({ flex: 1, height: 38, borderRadius: 9, fontSize: 13 })}><Check size={14} /> Adicionar</button>
            <button onClick={() => setShowNovoItem(false)} style={ghostBtnStyle({ flex: 1, height: 38, borderRadius: 9, fontSize: 13 })}><X size={14} /> Cancelar</button>
          </div>
        </div>
      )}

      <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        {items.map(item => {
          const low = item.quantidade < item.minimo;
          const historico = movimentosPorItem(item.id);
          return (
            <div key={item.id} style={cardStyle({ border: low ? `1.5px solid ${C.red}` : `1px solid ${C.line}` })}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <div style={{ fontWeight: 800, fontSize: 14 }}>{item.nome}</div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  {low && <div style={{ display: 'flex', alignItems: 'center', gap: 4, color: C.red, fontSize: 11, fontWeight: 800 }}><AlertTriangle size={13} /> Baixo</div>}
                  <IconBtn onClick={() => handleExcluirItem(item)} danger label={`Excluir ${item.nome}`}><Trash2 size={13} /></IconBtn>
                </div>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginTop: 10 }}>
                <button onClick={() => onAjusteRapido(grupo, item, -1)} disabled={busy} aria-label={`Diminuir ${item.nome}`} style={stepBtnStyle()}><Minus size={15} /></button>
                <div style={{ flex: 1, textAlign: 'center', background: low ? C.redSoft : C.cream, borderRadius: 10, padding: '9px 0', fontWeight: 800, fontSize: 15, color: low ? C.red : C.brown }}>
                  {item.quantidade} <span style={{ fontSize: 11, fontWeight: 700, color: C.brownSoft }}>{item.unidade}</span>
                </div>
                <button onClick={() => onAjusteRapido(grupo, item, 1)} disabled={busy} aria-label={`Aumentar ${item.nome}`} style={stepBtnStyle()}><Plus size={15} /></button>
              </div>
              <div style={{ display: 'flex', gap: 8, marginTop: 10 }}>
                <button onClick={() => abrirEntrada(item)} style={ghostBtnStyle({ flex: 1, height: 34, borderRadius: 9, fontSize: 11.5 })}>Registrar entrada</button>
                <button onClick={() => setHistoricoAbertoId(historicoAbertoId === item.id ? null : item.id)} style={ghostBtnStyle({ flex: 1, height: 34, borderRadius: 9, fontSize: 11.5 })}>
                  <History size={13} /> Histórico {historicoAbertoId === item.id ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                </button>
              </div>
              {entradaAbertaId === item.id && (
                <div style={{ marginTop: 10, background: C.cream, borderRadius: 10, padding: 10 }}>
                  <input value={entradaQtd} onChange={e => setEntradaQtd(e.target.value)} placeholder={`Qtd (${item.unidade})`} inputMode="decimal" style={{ ...inputStyle(), marginBottom: 6 }} />
                  <input value={entradaMotivo} onChange={e => setEntradaMotivo(e.target.value)} placeholder="Motivo (ex: Compra fornecedor X)" style={{ ...inputStyle(), marginBottom: 6 }} />
                  <div style={{ display: 'flex', gap: 6 }}>
                    <button onClick={() => confirmarEntrada(item)} disabled={busy} style={primaryBtnStyle({ flex: 1, height: 36, borderRadius: 9, fontSize: 12.5 })}>Confirmar</button>
                    <button onClick={() => setEntradaAbertaId(null)} style={ghostBtnStyle({ flex: 1, height: 36, borderRadius: 9, fontSize: 12.5 })}>Cancelar</button>
                  </div>
                </div>
              )}
              {historicoAbertoId === item.id && (
                <div style={{ marginTop: 10, borderTop: `1px dashed ${C.line}`, paddingTop: 8 }}>
                  {historico.length === 0 ? <div style={{ fontSize: 11.5, color: C.brownSoft }}>Sem movimentações registradas ainda.</div> : historico.map(m => (
                    <div key={m.id} style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11.5, padding: '3px 0', color: C.brownSoft }}>
                      <span>{formatDateBR(m.data)} · {m.motivo}</span>
                      <span style={{ fontWeight: 800, color: m.tipo === 'entrada' ? C.mint : C.red }}>{m.tipo === 'entrada' ? '+' : '-'}{m.quantidade} {item.unidade}</span>
                    </div>
                  ))}
                </div>
              )}
              <div style={{ fontSize: 10.5, color: C.brownSoft, marginTop: 8 }}>Alerta mínimo: {item.minimo} {item.unidade}</div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

/* ---------------------------------------------------------
   COMPONENTES AUXILIARES
--------------------------------------------------------- */
function SectionTitle({ title, subtitle }) {
  return (<div style={{ marginBottom: 14, marginTop: 4 }}><div style={{ fontFamily: 'Baloo 2, sans-serif', fontWeight: 800, fontSize: 20, color: C.brown }}>{title}</div>{subtitle && <div style={{ fontSize: 12.5, color: C.brownSoft, fontWeight: 600, marginTop: 1 }}>{subtitle}</div>}</div>);
}
function FieldLabel({ children }) { return <div style={{ fontSize: 11.5, fontWeight: 800, color: C.brownSoft, marginBottom: 4, marginTop: 8 }}>{children}</div>; }
function EmptyState({ text }) { return (<div style={{ textAlign: 'center', padding: '30px 16px', color: C.brownSoft, fontSize: 13, fontWeight: 600, background: '#fff', borderRadius: 14, border: `1px dashed ${C.line}` }}>{text}</div>); }
function StatChip({ label, value, color, bg }) { return (<div style={{ flex: 1, background: bg, borderRadius: 12, padding: '10px 12px' }}><div style={{ fontSize: 11, fontWeight: 700, color: C.brownSoft }}>{label}</div><div style={{ fontSize: 17, fontWeight: 800, color }}>{value}</div></div>); }
function IconBtn({ children, onClick, danger, label }) {
  return (<button onClick={onClick} aria-label={label} title={label} style={{ border: 'none', background: danger ? C.redSoft : C.mintSoft, color: danger ? C.red : C.mint, width: 30, height: 30, borderRadius: 9, display: 'flex', alignItems: 'center', justifyContent: 'center', cursor: 'pointer' }}>{children}</button>);
}
function stepBtnStyle() { return { border: 'none', background: C.berrySoft, color: C.berry, width: 34, height: 34, borderRadius: 10, display: 'flex', alignItems: 'center', justifyContent: 'center', cursor: 'pointer', flexShrink: 0 }; }
function inputStyle(extra = {}) { return { width: '100%', padding: '10px 12px', borderRadius: 10, border: `1.5px solid ${C.line}`, fontSize: 14, marginBottom: 10, background: '#fff', color: C.brown, fontWeight: 600, ...extra }; }
function cardStyle(extra = {}) { return { background: '#fff', borderRadius: 14, padding: 14, border: `1px solid ${C.line}`, boxShadow: '0 1px 3px rgba(58,42,34,0.05)', ...extra }; }
function primaryBtnStyle(extra = {}) { return { background: C.berry, color: '#fff', border: 'none', borderRadius: 12, padding: '10px 16px', fontWeight: 800, fontSize: 14, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 6, cursor: 'pointer', ...extra }; }
function ghostBtnStyle(extra = {}) { return { background: '#fff', color: C.brownSoft, border: `1.5px solid ${C.line}`, borderRadius: 12, padding: '10px 16px', fontWeight: 800, fontSize: 14, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 6, cursor: 'pointer', ...extra }; }

/* Backup Modal */
function BackupModal({ onClose, onExport, onImport }) {
  const fileInputRef = useRef(null);
  return (
    <div role="dialog" aria-modal="true" style={{ position: 'fixed', inset: 0, background: 'rgba(58,42,34,0.45)', zIndex: 100, display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 24 }}>
      <div style={{ background: '#fff', borderRadius: 16, padding: 20, maxWidth: 340, width: '100%' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 14 }}>
          <Database size={20} color={C.berry} />
          <div style={{ fontSize: 16, fontWeight: 800, color: C.brown }}>Backup dos Dados</div>
        </div>
        <p style={{ fontSize: 13, color: C.brownSoft, marginBottom: 16 }}>
          Exporte um arquivo de backup para não perder seus dados. Guarde em local seguro.
        </p>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          <button onClick={onExport} style={primaryBtnStyle({ width: '100%', height: 42, borderRadius: 10 })}>
            <Download size={16} /> Exportar Backup
          </button>
          <button onClick={() => fileInputRef.current?.click()} style={ghostBtnStyle({ width: '100%', height: 42, borderRadius: 10 })}>
            <Upload size={16} /> Importar Backup
          </button>
          <input
            ref={fileInputRef}
            type="file"
            accept="application/json,.json"
            style={{ display: 'none' }}
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) onImport(file);
              e.target.value = '';
            }}
          />
        </div>
        <button onClick={onClose} style={{ width: '100%', marginTop: 12, background: 'none', border: 'none', color: C.brownSoft, fontSize: 13, fontWeight: 700, cursor: 'pointer' }}>
          Fechar
        </button>
      </div>
    </div>
  );
}