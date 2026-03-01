/*
 * rat64pe  -  PE File Analyzer
 * ImGui + DirectX11 backend  (single exe, zero extra DLLs)
 *
 * Build (x64 Native Tools Command Prompt for VS):
 *
 *   1. Download Dear ImGui from https://github.com/ocornut/imgui
 *      Copy these files into your project folder:
 *        imgui.h  imgui.cpp  imgui_internal.h
 *        imgui_draw.cpp  imgui_tables.cpp  imgui_widgets.cpp
 *        backends/imgui_impl_win32.h  backends/imgui_impl_win32.cpp
 *        backends/imgui_impl_dx11.h   backends/imgui_impl_dx11.cpp
 *
 *   2. Run build_rat64pe_imgui.bat  (included)
 */

#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#define UNICODE
#define _UNICODE
#define WINVER       0x0601
#define _WIN32_WINNT 0x0601

#include <windows.h>
#include <commdlg.h>
#include <shellapi.h>
#include <d3d11.h>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <algorithm>
#include <cmath>
#include <fstream>
#include <sstream>

#include "imgui.h"
#include "backends/imgui_impl_win32.h"
#include "backends/imgui_impl_dx11.h"

#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "kernel32.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "shell32.lib")

// ──────────────────────────────────────────────────────────────────────────────
//  PE structures  (unchanged from original)
// ──────────────────────────────────────────────────────────────────────────────
struct PESection {
    char  name[9] = {};
    DWORD vaddr = 0, vsize = 0, rawOff = 0, rawSize = 0, chars = 0;
    double entropy = 0.0;
};
struct ImportFunc {
    std::string name;
    WORD hint = 0; ULONGLONG iat = 0;
    bool byOrd = false; WORD ordinal = 0;
};
struct ImportDll {
    std::string dll;
    DWORD iatRva = 0, iltRva = 0;
    std::vector<ImportFunc> funcs;
};
struct ExportFunc {
    std::string name, forwardStr;
    WORD ordinal = 0; DWORD rva = 0;
    bool forwarded = false;
};
struct RelocationEntry { DWORD rva = 0; WORD type = 0; };
struct RelocationBlock  { DWORD pageRva = 0; std::vector<RelocationEntry> entries; };
struct ResourceEntry    { std::string name; DWORD rva = 0, size = 0; int depth = 0; };
struct TlsInfo {
    ULONGLONG startAddr=0, endAddr=0, indexAddr=0, callbackArr=0;
    DWORD sizeOfZeroFill=0, characteristics=0;
};
struct DebugEntry {
    DWORD characteristics=0, timeDateStamp=0, type=0, sizeOfData=0,
          addrOfRawData=0, ptrToRawData=0;
    WORD  majorVer=0, minorVer=0;
    std::string typeName, pdbPath;
};
struct DAsmInstr {
    DWORD offset=0, rva=0; int length=1;
    std::string bytes, mnemonic, operands;
};
struct PEInfo {
    std::vector<BYTE>      data;
    std::string            filePath;
    bool valid=false, is64bit=false;
    std::string            errorMsg;
    IMAGE_DOS_HEADER       dos={};
    DWORD                  signature=0;
    IMAGE_FILE_HEADER      fileHdr={};
    IMAGE_OPTIONAL_HEADER32 opt32={};
    IMAGE_OPTIONAL_HEADER64 opt64={};
    std::vector<PESection>       sections;
    std::vector<ImportDll>       imports;
    std::vector<ExportFunc>      exports;
    std::string                  exportDllName;
    DWORD                        exportBase=0;
    std::vector<RelocationBlock> relocations;
    std::vector<ResourceEntry>   resources;
    TlsInfo                      tls={};
    bool                         hasTls=false;
    std::vector<DebugEntry>      debugDirs;
    std::string                  packer;
    std::vector<std::string>     strings;
    DWORD storedChecksum=0, computedChecksum=0;
    bool  checksumOk=false;
};

// ──────────────────────────────────────────────────────────────────────────────
//  Globals
// ──────────────────────────────────────────────────────────────────────────────
static PEInfo              g_pe;
static int                 g_activeTab = 0;
static char                g_strFilter[256] = {};
static std::string         g_hexText;      // cached hex dump text
static std::vector<DAsmInstr> g_disasm;   // cached disasm

// ── New feature globals ────────────────────────────────────────────────────────
// Disasm
static int    g_disasmSelRow   = -1;
static char   g_disasmFilter[128] = {};
static int    g_disasmJumpRva  = 0;
static bool   g_disasmJumpPending = false;
// Imports
static char   g_importFilter[128] = {};
static bool   g_showSuspiciousOnly = false;
// Strings export
static char   g_stringExportPath[MAX_PATH] = {};
// Hex Dump patch
static int    g_patchOffset    = 0;
static char   g_patchBytes[128]= {};
static bool   g_patchDirty     = false;
// Cross-ref jump
static int    g_xrefJumpOffset = -1;
static int    g_xrefJumpTab    = -1;
// Options
static int    g_strMinLen      = 5;
static int    g_disasmCount    = 200;
static bool   g_statusBar      = true;
// Popup flags
static bool   g_showAbout      = false;
static bool   g_showKeys       = false;
static bool   g_showOptions    = false;
static bool   g_showReport     = false;
static bool   g_showThreat     = false;
// Tab switch request from menus (needs SetSelected for one frame)
static int    g_requestedTab   = -1;

static ID3D11Device*           g_pd3dDevice    = nullptr;
static ID3D11DeviceContext*    g_pd3dCtx       = nullptr;
static IDXGISwapChain*         g_pSwapChain    = nullptr;
static ID3D11RenderTargetView* g_pRTV          = nullptr;
static HWND                    g_hWnd          = nullptr;

// ──────────────────────────────────────────────────────────────────────────────
//  Helpers (identical to original)
// ──────────────────────────────────────────────────────────────────────────────
static std::string FmtHex8 (BYTE v)     { char b[4];  snprintf(b,sizeof(b),"%02X",v);         return b; }
static std::string FmtHex16(WORD v)     { char b[8];  snprintf(b,sizeof(b),"%04X",v);         return b; }
static std::string FmtHex32(DWORD v)    { char b[16]; snprintf(b,sizeof(b),"%08X",v);         return b; }
static std::string FmtHex64(ULONGLONG v){ char b[24]; snprintf(b,sizeof(b),"%016llX",(unsigned long long)v); return b; }
static std::string FmtDec  (ULONGLONG v){ return std::to_string(v); }

static std::string FmtW(DWORD v)  { char b[32]; snprintf(b,sizeof(b),"0x%08X (%u)",v,v); return b; }
static std::string FmtWH(DWORD v) { char b[16]; snprintf(b,sizeof(b),"0x%08X",v);        return b; }
static std::string FmtS(WORD  v)  { char b[16]; snprintf(b,sizeof(b),"0x%04X (%u)",v,v); return b; }
static std::string FmtQ(ULONGLONG v){ char b[32]; snprintf(b,sizeof(b),"0x%016llX",(unsigned long long)v); return b; }

static std::string FmtTimestamp(DWORD ts) {
    time_t t = (time_t)ts;
    char buf[64]; struct tm tm_info={};
    gmtime_s(&tm_info, &t);
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S UTC", &tm_info);
    return std::string(buf) + " (" + FmtHex32(ts) + "h)";
}
static std::string FmtMachine(WORD m) {
    switch(m){
    case 0x014C: return "x86";  case 0x8664: return "x64";
    case 0x01C0: return "ARM";  case 0xAA64: return "ARM64";
    default: { char b[8]; snprintf(b,sizeof(b),"0x%04X",m); return b; }
    }
}
static std::string FmtSubsystem(WORD s) {
    switch(s){
    case 1: return "Native"; case 2: return "Windows GUI";
    case 3: return "Console"; case 10: return "EFI App";
    default: { char b[8]; snprintf(b,sizeof(b),"%u",s); return b; }
    }
}
static std::string FmtSecChars(DWORD c) {
    std::string s;
    if(c&0x20)    s+="CODE ";
    if(c&0x40)    s+="IDATA ";
    if(c&0x80)    s+="UDATA ";
    if(c&0x20000000) s+="EXEC ";
    if(c&0x40000000) s+="READ ";
    if(c&0x80000000) s+="WRITE ";
    return s.empty()?"None":s;
}
// ── Suspicious import detection ──────────────────────────────────────────────
static const char* g_suspImports[] = {
    // process injection / hollowing
    "VirtualAllocEx","WriteProcessMemory","CreateRemoteThread","NtUnmapViewOfSection",
    "SetThreadContext","ResumeThread","QueueUserAPC",
    // shellcode / loader tricks
    "VirtualProtect","LoadLibraryA","LoadLibraryW","GetProcAddress",
    // anti-debug / evasion
    "IsDebuggerPresent","CheckRemoteDebuggerPresent","NtQueryInformationProcess",
    "OutputDebugStringA","OutputDebugStringW",
    // persistence / registry
    "RegSetValueExA","RegSetValueExW","RegCreateKeyExA","RegCreateKeyExW",
    // network C2
    "WSAStartup","connect","InternetOpenA","InternetOpenUrlA","HttpSendRequestA",
    "URLDownloadToFileA","WinHttpOpen","WinHttpConnect",
    // crypto / ransomware
    "CryptEncrypt","CryptDecrypt","CryptGenRandom",
    // file deletion / cover tracks
    "DeleteFileA","DeleteFileW","MoveFileExA",
    nullptr
};

static bool IsSuspiciousImport(const std::string& fn) {
    for(int i=0; g_suspImports[i]; i++)
        if(fn == g_suspImports[i]) return true;
    return false;
}

static std::string FmtFileChars(WORD c) {
    std::string s;
    if(c&0x0002) s+="Executable ";
    if(c&0x2000) s+="DLL ";
    if(c&0x0100) s+="32bit ";
    if(c&0x0020) s+="LargeAddr ";
    return s.empty()?"None":s;
}

static DWORD RvaToOffset(const PEInfo& pe, DWORD rva) {
    for(auto& sec : pe.sections)
        if(rva >= sec.vaddr && rva < sec.vaddr + max(sec.vsize, sec.rawSize))
            return sec.rawOff + (rva - sec.vaddr);
    return rva;
}
template<typename T>
static bool PeRead(const PEInfo& pe, DWORD off, T& out) {
    if(off + sizeof(T) > pe.data.size()) return false;
    memcpy(&out, pe.data.data()+off, sizeof(T));
    return true;
}

// ──────────────────────────────────────────────────────────────────────────────
//  Entropy
// ──────────────────────────────────────────────────────────────────────────────
static double CalcEntropy(const BYTE* data, size_t size) {
    if(!size) return 0.0;
    DWORD freq[256]={};
    for(size_t i=0;i<size;i++) freq[data[i]]++;
    double e=0.0;
    for(int i=0;i<256;i++){
        if(!freq[i]) continue;
        double p=(double)freq[i]/size;
        e -= p*log2(p);
    }
    return e;
}
// Returns an ImGui-friendly color (R,G,B packed as ImVec4) for entropy value
static ImVec4 EntropyColor(double e) {
    // Charcoal palette: all muted, pulled toward gray
    if (e < 1.0) return {0.32f,0.30f,0.42f,1};  // very low   — dim violet
    if (e < 4.0) return {0.38f,0.52f,0.42f,1};  // normal     — muted sage
    if (e < 6.0) return {0.58f,0.50f,0.28f,1};  // elevated   — muted khaki
    if (e < 7.0) return {0.62f,0.40f,0.26f,1};  // high       — muted terra
    return              {0.65f,0.30f,0.30f,1};  // encrypted  — muted crimson
}

// ──────────────────────────────────────────────────────────────────────────────
//  Checksum
// ──────────────────────────────────────────────────────────────────────────────
static DWORD ComputePEChecksum(const std::vector<BYTE>& data) {
    size_t size = data.size();
    const WORD* buf = (const WORD*)data.data();
    size_t words = size/2;
    DWORD csum=0;
    for(size_t i=0;i<words;i++){
        csum += buf[i];
        if(csum>0xFFFF) csum=(csum&0xFFFF)+(csum>>16);
    }
    if(size&1){ csum+=data[size-1]; if(csum>0xFFFF) csum=(csum&0xFFFF)+(csum>>16); }
    csum=(csum&0xFFFF)+(csum>>16);
    csum+=(DWORD)size;
    return csum;
}

// ──────────────────────────────────────────────────────────────────────────────
//  Packer detection
// ──────────────────────────────────────────────────────────────────────────────
struct Sig { std::string name; std::vector<BYTE> pat; std::vector<bool> wc; };
static Sig g_sigs[] = {
    {"UPX",         {0x60,0xBE,0,0,0,0,0x8D,0xBE}, {0,0,1,1,1,1,0,0}},
    {"MPRESS",      {0x60,0xE8,0,0,0,0,0x58},       {0,0,1,1,1,1,0}},
    {"ASPack",      {0x60,0xEB,0x03,0x9D,0xFF,0xE7,0x9D,0xEB},{0,0,0,0,0,0,0,0}},
    {"PECompact",   {0xEB,0x06,0x68,0,0,0,0,0xC3},  {0,0,0,1,1,1,1,0}},
};
static std::string DetectPacker(const PEInfo& pe) {
    if(pe.data.empty()) return "None";
    auto getDir=[&](int idx)->IMAGE_DATA_DIRECTORY{
        if(pe.is64bit&&idx<16) return pe.opt64.DataDirectory[idx];
        if(!pe.is64bit&&idx<16) return pe.opt32.DataDirectory[idx];
        return{};
    };
    if(auto d=getDir(14); d.VirtualAddress&&d.Size) return ".NET / CLR";
    DWORD epRva = pe.is64bit?pe.opt64.AddressOfEntryPoint:pe.opt32.AddressOfEntryPoint;
    DWORD epOff = RvaToOffset(pe,epRva);
    for(auto& sig : g_sigs){
        if(epOff+sig.pat.size()>pe.data.size()) continue;
        bool ok=true;
        for(size_t i=0;i<sig.pat.size();i++){
            if(i<sig.wc.size()&&sig.wc[i]) continue;
            if(pe.data[epOff+i]!=sig.pat[i]){ok=false;break;}
        }
        if(ok) return sig.name;
    }
    for(auto& sec:pe.sections){
        std::string n=sec.name;
        if(n=="UPX0"||n=="UPX1")    return "UPX";
        if(n==".vmp0")              return "VMProtect";
        if(n=="Themida")            return "Themida";
        if(n==".enigma1")           return "Enigma";
        if(n=="ASPack")             return "ASPack";
        if(n==".MPRESS1")           return "MPRESS";
        if(n==".nsp1")              return "NsPack";
    }
    if(!pe.sections.empty()&&pe.sections[0].entropy>7.2)
        return "Unknown packer (high entropy)";
    return "None detected";
}

// ──────────────────────────────────────────────────────────────────────────────
//  String extraction
// ──────────────────────────────────────────────────────────────────────────────
static std::vector<std::string> ExtractStrings(const PEInfo& pe, size_t minLen=5) {
    std::vector<std::string> result;
    const BYTE* data=pe.data.data(); size_t size=pe.data.size();
    std::string cur;
    for(size_t i=0;i<size;i++){
        BYTE b=data[i];
        if(b>=0x20&&b<0x7F) cur+=(char)b;
        else{ if(cur.size()>=minLen) result.push_back(cur); cur.clear(); }
    }
    if(cur.size()>=minLen) result.push_back(cur);
    for(size_t i=0;i+1<size;i+=2){
        WORD w=*(WORD*)(data+i);
        if(w>=0x20&&w<0x7F){
            std::string ws; size_t j=i;
            while(j+1<size){ WORD c=*(WORD*)(data+j); if(c>=0x20&&c<0x7F){ws+=(char)c;j+=2;}else break; }
            if(ws.size()>=minLen){ result.push_back("[W] "+ws); i=j-2; }
        }
    }
    std::set<std::string> seen; std::vector<std::string> out;
    for(auto& s:result) if(seen.insert(s).second) out.push_back(s);
    return out;
}

// ──────────────────────────────────────────────────────────────────────────────
//  Simple x86-64 disassembler (identical logic, just returns vector)
// ──────────────────────────────────────────────────────────────────────────────
static DAsmInstr DisasmOne(const BYTE* buf, DWORD offset, DWORD rva, int maxLen) {
    DAsmInstr ins; ins.offset=offset; ins.rva=rva;
    if(maxLen<=0){ins.mnemonic="??";return ins;}
    int i=0; bool rex_w=false,rex_r=false,rex_b=false,p66=false;
    while(i<maxLen){
        BYTE b=buf[i];
        if(b==0x66){p66=true;i++;}
        else if(b>=0x40&&b<=0x4F){rex_w=(b&8)!=0;rex_r=(b&4)!=0;rex_b=(b&1)!=0;i++;}
        else break;
    }
    if(i>=maxLen){ins.mnemonic="??";ins.length=i+1;return ins;}
    BYTE op=buf[i++]; char tmp[128];
    static const char* r64[]={"rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi","r8","r9","r10","r11","r12","r13","r14","r15"};
    static const char* r32[]={"eax","ecx","edx","ebx","esp","ebp","esi","edi","r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d"};
    const char** regs=rex_w?r64:r32;
    switch(op){
    case 0x90:ins.mnemonic="nop";break;
    case 0xCC:ins.mnemonic="int3";break;
    case 0xC3:ins.mnemonic="ret";break;
    case 0xC9:ins.mnemonic="leave";break;
    case 0x55:ins.mnemonic="push";ins.operands=rex_w?"rbp":"ebp";break;
    case 0x5D:ins.mnemonic="pop";ins.operands=rex_w?"rbp":"ebp";break;
    case 0x50:case 0x51:case 0x52:case 0x53:case 0x54:case 0x56:case 0x57:
        ins.mnemonic="push";ins.operands=rex_w?r64[op&7]:r32[op&7];break;
    case 0x58:case 0x59:case 0x5A:case 0x5B:case 0x5C:case 0x5E:case 0x5F:
        ins.mnemonic="pop";ins.operands=rex_w?r64[op&7]:r32[op&7];break;
    case 0xE8:{
        if(i+3<maxLen){int32_t r=*(int32_t*)(buf+i);i+=4;snprintf(tmp,sizeof(tmp),"%08X",rva+i+r);ins.mnemonic="call";ins.operands=tmp;}
        else{ins.mnemonic="call";i=maxLen;}break;}
    case 0xE9:{
        if(i+3<maxLen){int32_t r=*(int32_t*)(buf+i);i+=4;snprintf(tmp,sizeof(tmp),"%08X",rva+i+r);ins.mnemonic="jmp";ins.operands=tmp;}
        else{ins.mnemonic="jmp";i=maxLen;}break;}
    case 0xEB:{
        if(i<maxLen){int8_t r=(int8_t)buf[i];i++;snprintf(tmp,sizeof(tmp),"%08X",rva+i+r);ins.mnemonic="jmp short";ins.operands=tmp;}break;}
    case 0x74:case 0x75:case 0x7C:case 0x7D:case 0x7E:case 0x7F:
    case 0x70:case 0x71:case 0x72:case 0x73:case 0x78:case 0x79:case 0x7A:case 0x7B:{
        const char* jcc[]={"jo","jno","jb","jnb","jz","jnz","jbe","ja","js","jns","jp","jnp","jl","jge","jle","jg"};
        if(i<maxLen){int8_t r=(int8_t)buf[i];i++;snprintf(tmp,sizeof(tmp),"%08X",rva+i+r);ins.mnemonic=jcc[op-0x70];ins.operands=tmp;}break;}
    case 0xB8:case 0xB9:case 0xBA:case 0xBB:case 0xBC:case 0xBD:case 0xBE:case 0xBF:
        ins.mnemonic="mov";
        if(rex_w&&i+7<maxLen){uint64_t imm=*(uint64_t*)(buf+i);i+=8;snprintf(tmp,sizeof(tmp),"%s, %016llXh",r64[op&7],(unsigned long long)imm);}
        else if(i+3<maxLen){uint32_t imm=*(uint32_t*)(buf+i);i+=4;snprintf(tmp,sizeof(tmp),"%s, %08Xh",r32[op&7],imm);}
        ins.operands=tmp;break;
    case 0x89:case 0x8B:{
        if(i<maxLen){BYTE mrm=buf[i];i++;int reg=((mrm>>3)&7)+(rex_r?8:0);int rm=(mrm&7)+(rex_b?8:0);
        ins.mnemonic="mov";
        if((mrm>>6)==3){if(op==0x89)snprintf(tmp,sizeof(tmp),"%s, %s",regs[rm],regs[reg]);else snprintf(tmp,sizeof(tmp),"%s, %s",regs[reg],regs[rm]);}
        else{if(op==0x89)snprintf(tmp,sizeof(tmp),"[%s], %s",regs[rm],regs[reg]);else snprintf(tmp,sizeof(tmp),"%s, [%s]",regs[reg],regs[rm]);}
        ins.operands=tmp;}break;}
    case 0xFF:{
        if(i<maxLen){BYTE mrm=buf[i];i++;int which=(mrm>>3)&7;int rm=(mrm&7)+(rex_b?8:0);
        const char* mn[]={"inc","dec","call","call far","jmp","jmp far","push","???"};
        ins.mnemonic=mn[which];
        if((mrm>>6)==3)ins.operands=regs[rm];else{snprintf(tmp,sizeof(tmp),"[%s]",regs[rm]);ins.operands=tmp;}}break;}
    case 0x83:{
        if(i+1<maxLen){BYTE mrm=buf[i];i++;int which=(mrm>>3)&7;int rm=(mrm&7)+(rex_b?8:0);int8_t imm=(int8_t)buf[i];i++;
        const char* ops[]={"add","or","adc","sbb","and","sub","xor","cmp"};
        if((mrm>>6)==3)snprintf(tmp,sizeof(tmp),"%s, %02Xh",regs[rm],(BYTE)imm);else snprintf(tmp,sizeof(tmp),"[%s], %02Xh",regs[rm],(BYTE)imm);
        ins.mnemonic=ops[which];ins.operands=tmp;}break;}
    case 0x0F:{
        if(i<maxLen){BYTE op2=buf[i++];
        if(op2>=0x80&&op2<=0x8F&&i+3<maxLen){
            const char* jcc[]={"jo","jno","jb","jnb","jz","jnz","jbe","ja","js","jns","jp","jnp","jl","jge","jle","jg"};
            int32_t r=*(int32_t*)(buf+i);i+=4;snprintf(tmp,sizeof(tmp),"%08X",rva+i+r);
            ins.mnemonic=jcc[op2-0x80];ins.operands=tmp;}
        else{snprintf(tmp,sizeof(tmp),"0F %02X",op2);ins.mnemonic=tmp;}}break;}
    default:{snprintf(tmp,sizeof(tmp),"db %02Xh",op);ins.mnemonic=tmp;break;}
    }
    ins.length=i;
    for(int k=0;k<i&&k<8;k++){snprintf(tmp,sizeof(tmp),"%02X ",buf[k]);ins.bytes+=tmp;}
    return ins;
}

static std::vector<DAsmInstr> Disassemble(const PEInfo& pe, DWORD fileOff, DWORD rva, int count) {
    std::vector<DAsmInstr> out;
    if(fileOff>=pe.data.size()) return out;
    const BYTE* buf=pe.data.data()+fileOff;
    int avail=(int)(pe.data.size()-fileOff);
    DWORD curOff=fileOff, curRva=rva;
    for(int n=0;n<count&&(int)(curOff-fileOff)<avail;n++){
        int left=avail-(int)(curOff-fileOff);
        DAsmInstr ins=DisasmOne(buf+(curOff-fileOff),curOff,curRva,left);
        if(ins.length<=0) ins.length=1;
        out.push_back(ins);
        curOff+=ins.length; curRva+=ins.length;
    }
    return out;
}

// ──────────────────────────────────────────────────────────────────────────────
//  PE parser  (identical to original)
// ──────────────────────────────────────────────────────────────────────────────
static bool ParseResourceDir(PEInfo& pe, DWORD dirRva, DWORD dirOff, int depth, std::string prefix) {
    if(dirOff+sizeof(IMAGE_RESOURCE_DIRECTORY)>pe.data.size()) return false;
    IMAGE_RESOURCE_DIRECTORY dir;
    memcpy(&dir,pe.data.data()+dirOff,sizeof(dir));
    int total=dir.NumberOfNamedEntries+dir.NumberOfIdEntries;
    for(int i=0;i<total;i++){
        DWORD eOff=dirOff+sizeof(IMAGE_RESOURCE_DIRECTORY)+i*sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY);
        if(eOff+sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY)>pe.data.size()) break;
        IMAGE_RESOURCE_DIRECTORY_ENTRY ent;
        memcpy(&ent,pe.data.data()+eOff,sizeof(ent));
        std::string name;
        if(!ent.NameIsString){
            const char* rt[]={nullptr,"Cursor","Bitmap","Icon","Menu","Dialog","String","FontDir","Font",
                "Accelerator","RCData","MessageTable","GroupCursor",nullptr,"GroupIcon",nullptr,"Version",
                "DlgInclude",nullptr,"PlugPlay","VXD","AniCursor","AniIcon","HTML","Manifest"};
            DWORD id=ent.Id;
            if(depth==0&&id<25&&rt[id]) name=rt[id];
            else{ char b[16]; snprintf(b,sizeof(b),"%u",id); name=b; }
        }
        std::string fullName=prefix.empty()?name:prefix+"/"+name;
        if(ent.DataIsDirectory){
            DWORD rsrcOff=0,rsrcRva=0;
            for(auto& sec:pe.sections) if(strcmp(sec.name,".rsrc")==0){rsrcOff=sec.rawOff;rsrcRva=sec.vaddr;break;}
            ParseResourceDir(pe,rsrcRva,rsrcOff+(ent.OffsetToDirectory&0x7FFFFFFF),depth+1,fullName);
        } else {
            DWORD rsrcOff=0;
            for(auto& sec:pe.sections) if(strcmp(sec.name,".rsrc")==0){rsrcOff=sec.rawOff;break;}
            DWORD deOff=rsrcOff+(ent.OffsetToData&0x7FFFFFFF);
            if(deOff+sizeof(IMAGE_RESOURCE_DATA_ENTRY)<=pe.data.size()){
                IMAGE_RESOURCE_DATA_ENTRY de;
                memcpy(&de,pe.data.data()+deOff,sizeof(de));
                pe.resources.push_back({fullName,de.OffsetToData,de.Size,depth});
            }
        }
    }
    return true;
}

static void ParsePE(PEInfo& pe) {
    auto& data=pe.data;
    if(data.size()<sizeof(IMAGE_DOS_HEADER)){pe.errorMsg="File too small";return;}
    memcpy(&pe.dos,data.data(),sizeof(IMAGE_DOS_HEADER));
    if(pe.dos.e_magic!=IMAGE_DOS_SIGNATURE){pe.errorMsg="Bad DOS signature";return;}
    DWORD ntOff=pe.dos.e_lfanew;
    if(ntOff+4+sizeof(IMAGE_FILE_HEADER)>=data.size()){pe.errorMsg="NT header OOB";return;}
    memcpy(&pe.signature,data.data()+ntOff,4);
    if(pe.signature!=IMAGE_NT_SIGNATURE){pe.errorMsg="Bad PE signature";return;}
    memcpy(&pe.fileHdr,data.data()+ntOff+4,sizeof(IMAGE_FILE_HEADER));
    DWORD optOff=ntOff+4+sizeof(IMAGE_FILE_HEADER);
    if(optOff+2>data.size()){pe.errorMsg="No optional header";return;}
    WORD magic=*(WORD*)(data.data()+optOff);
    if(magic==IMAGE_NT_OPTIONAL_HDR64_MAGIC){
        pe.is64bit=true;
        if(optOff+sizeof(IMAGE_OPTIONAL_HEADER64)>data.size()){pe.errorMsg="OptHdr64 OOB";return;}
        memcpy(&pe.opt64,data.data()+optOff,sizeof(IMAGE_OPTIONAL_HEADER64));
        pe.storedChecksum=pe.opt64.CheckSum;
    } else {
        pe.is64bit=false;
        if(optOff+sizeof(IMAGE_OPTIONAL_HEADER32)>data.size()){pe.errorMsg="OptHdr32 OOB";return;}
        memcpy(&pe.opt32,data.data()+optOff,sizeof(IMAGE_OPTIONAL_HEADER32));
        pe.storedChecksum=pe.opt32.CheckSum;
    }
    // Sections
    DWORD secOff=optOff+pe.fileHdr.SizeOfOptionalHeader;
    for(WORD i=0;i<pe.fileHdr.NumberOfSections;i++){
        DWORD off=secOff+i*sizeof(IMAGE_SECTION_HEADER);
        if(off+sizeof(IMAGE_SECTION_HEADER)>data.size()) break;
        IMAGE_SECTION_HEADER sh; memcpy(&sh,data.data()+off,sizeof(sh));
        PESection sec; memcpy(sec.name,sh.Name,8);
        sec.vaddr=sh.VirtualAddress; sec.vsize=sh.Misc.VirtualSize;
        sec.rawOff=sh.PointerToRawData; sec.rawSize=sh.SizeOfRawData;
        sec.chars=sh.Characteristics;
        if(sec.rawOff<data.size())
            sec.entropy=CalcEntropy(data.data()+sec.rawOff,min((size_t)sec.rawSize,data.size()-sec.rawOff));
        pe.sections.push_back(sec);
    }
    // Data dir helper
    auto getDir=[&](int idx)->IMAGE_DATA_DIRECTORY{
        if(pe.is64bit&&idx<16) return pe.opt64.DataDirectory[idx];
        if(!pe.is64bit&&idx<16) return pe.opt32.DataDirectory[idx];
        return{};
    };
    // Imports
    auto impDir=getDir(IMAGE_DIRECTORY_ENTRY_IMPORT);
    if(impDir.VirtualAddress&&impDir.Size){
        DWORD off=RvaToOffset(pe,impDir.VirtualAddress);
        while(off+sizeof(IMAGE_IMPORT_DESCRIPTOR)<=data.size()){
            IMAGE_IMPORT_DESCRIPTOR iid; memcpy(&iid,data.data()+off,sizeof(iid));
            if(!iid.Name&&!iid.FirstThunk) break;
            ImportDll dll; dll.iatRva=iid.FirstThunk; dll.iltRva=iid.OriginalFirstThunk;
            DWORD nameOff=RvaToOffset(pe,iid.Name);
            while(nameOff<data.size()&&data[nameOff]) dll.dll+=(char)data[nameOff++];
            DWORD thunkRva=iid.OriginalFirstThunk?iid.OriginalFirstThunk:iid.FirstThunk;
            DWORD thunkOff=RvaToOffset(pe,thunkRva);
            while(true){
                ImportFunc fn;
                if(pe.is64bit){
                    if(thunkOff+8>data.size()) break;
                    ULONGLONG thunk=*(ULONGLONG*)(data.data()+thunkOff);
                    if(!thunk) break;
                    fn.iat=thunk;
                    if(thunk&(1ULL<<63)){fn.byOrd=true;fn.ordinal=(WORD)(thunk&0xFFFF);fn.name="#"+std::to_string(fn.ordinal);}
                    else{DWORD hOff=RvaToOffset(pe,(DWORD)(thunk&0x7FFFFFFF));if(hOff+2<data.size()){fn.hint=*(WORD*)(data.data()+hOff);DWORD ns=hOff+2;while(ns<data.size()&&data[ns])fn.name+=(char)data[ns++];}}
                    thunkOff+=8;
                } else {
                    if(thunkOff+4>data.size()) break;
                    DWORD thunk=*(DWORD*)(data.data()+thunkOff);
                    if(!thunk) break;
                    fn.iat=thunk;
                    if(thunk&0x80000000){fn.byOrd=true;fn.ordinal=(WORD)(thunk&0xFFFF);fn.name="#"+std::to_string(fn.ordinal);}
                    else{DWORD hOff=RvaToOffset(pe,thunk&0x7FFFFFFF);if(hOff+2<data.size()){fn.hint=*(WORD*)(data.data()+hOff);DWORD ns=hOff+2;while(ns<data.size()&&data[ns])fn.name+=(char)data[ns++];}}
                    thunkOff+=4;
                }
                if(fn.name.empty()) fn.name="(unnamed)";
                dll.funcs.push_back(fn);
                if(dll.funcs.size()>4096) break;
            }
            pe.imports.push_back(dll);
            off+=sizeof(IMAGE_IMPORT_DESCRIPTOR);
        }
    }
    // Exports
    auto expDir=getDir(IMAGE_DIRECTORY_ENTRY_EXPORT);
    if(expDir.VirtualAddress&&expDir.Size){
        DWORD off=RvaToOffset(pe,expDir.VirtualAddress);
        if(off+sizeof(IMAGE_EXPORT_DIRECTORY)<=data.size()){
            IMAGE_EXPORT_DIRECTORY ed; memcpy(&ed,data.data()+off,sizeof(ed));
            pe.exportBase=ed.Base;
            DWORD nOff=RvaToOffset(pe,ed.Name);
            while(nOff<data.size()&&data[nOff]) pe.exportDllName+=(char)data[nOff++];
            DWORD fnTbl=RvaToOffset(pe,ed.AddressOfFunctions);
            DWORD nmTbl=RvaToOffset(pe,ed.AddressOfNames);
            DWORD ordTbl=RvaToOffset(pe,ed.AddressOfNameOrdinals);
            std::map<WORD,std::string> o2n;
            for(DWORD i=0;i<ed.NumberOfNames&&(nmTbl+i*4+4)<=data.size();i++){
                DWORD nrva=*(DWORD*)(data.data()+nmTbl+i*4); DWORD noff2=RvaToOffset(pe,nrva);
                std::string nm; while(noff2<data.size()&&data[noff2]) nm+=(char)data[noff2++];
                if(ordTbl+i*2+2<=data.size()) o2n[*(WORD*)(data.data()+ordTbl+i*2)]=nm;
            }
            for(DWORD i=0;i<ed.NumberOfFunctions&&(fnTbl+i*4+4)<=data.size();i++){
                DWORD rva2=*(DWORD*)(data.data()+fnTbl+i*4); if(!rva2) continue;
                ExportFunc ef; ef.ordinal=(WORD)(ed.Base+i); ef.rva=rva2;
                ef.name=o2n.count((WORD)i)?o2n[(WORD)i]:"(unnamed)";
                if(rva2>=expDir.VirtualAddress&&rva2<expDir.VirtualAddress+expDir.Size){
                    ef.forwarded=true; DWORD foff=RvaToOffset(pe,rva2);
                    while(foff<data.size()&&data[foff]) ef.forwardStr+=(char)data[foff++];
                }
                pe.exports.push_back(ef);
            }
        }
    }
    // Relocations
    auto relDir=getDir(IMAGE_DIRECTORY_ENTRY_BASERELOC);
    if(relDir.VirtualAddress&&relDir.Size){
        DWORD off=RvaToOffset(pe,relDir.VirtualAddress);
        DWORD end2=off+relDir.Size;
        while(off+sizeof(IMAGE_BASE_RELOCATION)<=min(end2,(DWORD)data.size())){
            IMAGE_BASE_RELOCATION blk; memcpy(&blk,data.data()+off,sizeof(blk));
            if(!blk.SizeOfBlock||blk.SizeOfBlock<8) break;
            RelocationBlock rb; rb.pageRva=blk.VirtualAddress;
            DWORD n=(blk.SizeOfBlock-8)/2;
            for(DWORD i=0;i<n;i++){WORD e=*(WORD*)(data.data()+off+8+i*2);WORD t=e>>12;if(t)rb.entries.push_back({rb.pageRva+(e&0xFFF),t});}
            pe.relocations.push_back(rb); off+=blk.SizeOfBlock;
        }
    }
    // Resources
    auto rsrc=getDir(IMAGE_DIRECTORY_ENTRY_RESOURCE);
    if(rsrc.VirtualAddress&&rsrc.Size) ParseResourceDir(pe,rsrc.VirtualAddress,RvaToOffset(pe,rsrc.VirtualAddress),0,"");
    // TLS
    auto tlsDir=getDir(IMAGE_DIRECTORY_ENTRY_TLS);
    if(tlsDir.VirtualAddress&&tlsDir.Size){
        pe.hasTls=true; DWORD off=RvaToOffset(pe,tlsDir.VirtualAddress);
        if(pe.is64bit){IMAGE_TLS_DIRECTORY64 t64;if(off+sizeof(t64)<=data.size()){memcpy(&t64,data.data()+off,sizeof(t64));pe.tls={t64.StartAddressOfRawData,t64.EndAddressOfRawData,t64.AddressOfIndex,t64.AddressOfCallBacks,t64.SizeOfZeroFill,t64.Characteristics};}}
        else{IMAGE_TLS_DIRECTORY32 t32;if(off+sizeof(t32)<=data.size()){memcpy(&t32,data.data()+off,sizeof(t32));pe.tls={t32.StartAddressOfRawData,t32.EndAddressOfRawData,t32.AddressOfIndex,t32.AddressOfCallBacks,t32.SizeOfZeroFill,t32.Characteristics};}}
    }
    // Debug
    auto dbgDir=getDir(IMAGE_DIRECTORY_ENTRY_DEBUG);
    if(dbgDir.VirtualAddress&&dbgDir.Size){
        DWORD off=RvaToOffset(pe,dbgDir.VirtualAddress);
        DWORD cnt=dbgDir.Size/sizeof(IMAGE_DEBUG_DIRECTORY);
        for(DWORD i=0;i<cnt&&off+sizeof(IMAGE_DEBUG_DIRECTORY)<=data.size();i++){
            IMAGE_DEBUG_DIRECTORY dd; memcpy(&dd,data.data()+off,sizeof(dd));
            DebugEntry de; de.type=dd.Type; de.timeDateStamp=dd.TimeDateStamp;
            de.majorVer=dd.MajorVersion; de.minorVer=dd.MinorVersion;
            de.sizeOfData=dd.SizeOfData; de.addrOfRawData=dd.AddressOfRawData; de.ptrToRawData=dd.PointerToRawData;
            const char* tn[]={"Unknown","COFF","CodeView","FPO","Misc","Exception","Fixup","OMAP_TO_SRC","OMAP_FROM_SRC","Borland","Reserved","CLSID","VCFeature","POGO","ILTCG","MPX","Repro"};
            de.typeName=(dd.Type<17)?tn[dd.Type]:"Unknown";
            if(dd.Type==2&&dd.PointerToRawData&&dd.SizeOfData>24){
                DWORD pOff=dd.PointerToRawData;
                if(pOff+4<=data.size()&&*(DWORD*)(data.data()+pOff)==0x53445352){
                    DWORD nOff2=pOff+4+16+4;
                    while(nOff2<data.size()&&data[nOff2]) de.pdbPath+=(char)data[nOff2++];
                }
            }
            pe.debugDirs.push_back(de); off+=sizeof(IMAGE_DEBUG_DIRECTORY);
        }
    }
    pe.computedChecksum=ComputePEChecksum(data);
    pe.checksumOk=(pe.storedChecksum==0)||(pe.storedChecksum==pe.computedChecksum);
    pe.strings=ExtractStrings(pe);
    pe.packer=DetectPacker(pe);
    pe.valid=true;
}

// ──────────────────────────────────────────────────────────────────────────────
//  Hex dump builder
// ──────────────────────────────────────────────────────────────────────────────
static std::string BuildHexText(const PEInfo& pe, DWORD start, DWORD len) {
    if(pe.data.empty()) return "";
    DWORD end=min((DWORD)pe.data.size(), start+len);
    std::string text; text.reserve((end-start)*5);
    char line[128];
    for(DWORD off=start;off<end;off+=16){
        snprintf(line,sizeof(line),"%08X  ",off); text+=line;
        for(int j=0;j<16;j++){
            if(off+j<end){ snprintf(line,sizeof(line),"%02X ",pe.data[off+j]); text+=line; }
            else text+="   ";
            if(j==7) text+=" ";
        }
        text+=" |";
        for(int j=0;j<16&&off+j<end;j++){
            BYTE b=pe.data[off+j];
            text+=(char)((b>=0x20&&b<0x7F)?b:'.');
        }
        text+="|\n";
    }
    return text;
}

// ──────────────────────────────────────────────────────────────────────────────
//  File loading
// ──────────────────────────────────────────────────────────────────────────────
static void LoadFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary|std::ios::ate);
    if(!f.is_open()) return;
    size_t sz=f.tellg(); f.seekg(0);
    g_pe=PEInfo{}; g_pe.filePath=path;
    g_pe.data.resize(sz);
    f.read((char*)g_pe.data.data(),sz);
    f.close();
    ParsePE(g_pe);
    g_activeTab=0;
    g_hexText=BuildHexText(g_pe,0,4096);
    if(g_pe.valid){
        DWORD epRva=g_pe.is64bit?g_pe.opt64.AddressOfEntryPoint:g_pe.opt32.AddressOfEntryPoint;
        DWORD epOff=RvaToOffset(g_pe,epRva);
        g_disasm=Disassemble(g_pe,epOff,epRva,g_disasmCount);
    }
    memset(g_strFilter,0,sizeof(g_strFilter));
    memset(g_disasmFilter,0,sizeof(g_disasmFilter));
    g_disasmSelRow=-1;
}

static void OpenFileDlg() {
    wchar_t path[MAX_PATH]={};
    OPENFILENAMEW ofn{}; ofn.lStructSize=sizeof(ofn); ofn.hwndOwner=g_hWnd;
    ofn.lpstrFile=path; ofn.nMaxFile=MAX_PATH;
    ofn.lpstrFilter=L"PE Files\0*.exe;*.dll;*.sys;*.ocx\0All Files\0*.*\0";
    ofn.Flags=OFN_FILEMUSTEXIST;
    if(!GetOpenFileNameW(&ofn)) return;
    char apath[MAX_PATH]={};
    WideCharToMultiByte(CP_UTF8,0,path,-1,apath,MAX_PATH,nullptr,nullptr);
    LoadFile(apath);
}

// ──────────────────────────────────────────────────────────────────────────────
//  UI helpers
// ──────────────────────────────────────────────────────────────────────────────
// Colored text helpers
static void TextColored(ImVec4 c, const char* fmt, ...) {
    va_list a; va_start(a,fmt);
    ImGui::PushStyleColor(ImGuiCol_Text,c);
    ImGui::TextV(fmt,a);
    ImGui::PopStyleColor();
    va_end(a);
}

// Row with colored value column  (for tables)
static void TableRowKV(const char* key, const char* val, ImVec4 valCol={0.78f,0.77f,0.81f,1}) {
    ImGui::TableNextRow();
    ImGui::TableSetColumnIndex(0);
    ImGui::TextUnformatted(key);
    ImGui::TableSetColumnIndex(1);
    ImGui::PushStyleColor(ImGuiCol_Text,valCol);
    ImGui::TextUnformatted(val);
    ImGui::PopStyleColor();
}
static void TableRowKV3(const char* key, const char* val, const char* desc) {
    ImGui::TableNextRow();
    ImGui::TableSetColumnIndex(0); ImGui::TextUnformatted(key);
    ImGui::TableSetColumnIndex(1); ImGui::PushStyleColor(ImGuiCol_Text,{0.56f,0.52f,0.68f,1}); ImGui::TextUnformatted(val); ImGui::PopStyleColor();
    ImGui::TableSetColumnIndex(2); ImGui::PushStyleColor(ImGuiCol_Text,{0.42f,0.40f,0.48f,1}); ImGui::TextUnformatted(desc); ImGui::PopStyleColor();
}
static void SectionHeader(const char* txt) {
    ImGui::Spacing();
    ImGui::PushStyleColor(ImGuiCol_Text,{0.56f,0.52f,0.68f,1});
    ImGui::TextUnformatted(txt);
    ImGui::PopStyleColor();
    ImGui::Separator();
}

// ──────────────────────────────────────────────────────────────────────────────
//  Tab renderers
// ──────────────────────────────────────────────────────────────────────────────
static void RenderHeaders() {
    if(!g_pe.valid) { ImGui::TextDisabled("No file loaded."); return; }
    auto& pe=g_pe;
    if(ImGui::BeginTable("hdr",3,ImGuiTableFlags_Borders|ImGuiTableFlags_RowBg|ImGuiTableFlags_ScrollY|ImGuiTableFlags_SizingFixedFit)) {
        ImGui::TableSetupScrollFreeze(0,1);
        ImGui::TableSetupColumn("Field",  ImGuiTableColumnFlags_WidthFixed,200);
        ImGui::TableSetupColumn("Value",  ImGuiTableColumnFlags_WidthFixed,340);
        ImGui::TableSetupColumn("Description",ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableHeadersRow();

        // --- File Info ---
        ImGui::TableNextRow(); ImGui::TableSetColumnIndex(0);
        ImGui::PushStyleColor(ImGuiCol_Text,{0.56f,0.52f,0.68f,1});
        ImGui::TextUnformatted("[ File Info ]"); ImGui::PopStyleColor();

        TableRowKV3("Path",      pe.filePath.c_str(),                        "");
        TableRowKV3("Size",      FmtDec(pe.data.size()).c_str(),             "bytes");
        TableRowKV3("Arch",      pe.is64bit?"PE32+ (64-bit)":"PE32 (32-bit)","");
        TableRowKV3("Packer",    pe.packer.c_str(),                          "");
        {
            std::string cs=FmtHex32(pe.storedChecksum)+"h (stored)  vs  "+FmtHex32(pe.computedChecksum)+"h (computed)";
            ImVec4 col=pe.checksumOk?ImVec4{0.40f,0.62f,0.46f,1}:ImVec4{1,0.31f,0.31f,1};
            ImGui::TableNextRow(); ImGui::TableSetColumnIndex(0); ImGui::TextUnformatted("Checksum");
            ImGui::TableSetColumnIndex(1); ImGui::PushStyleColor(ImGuiCol_Text,col); ImGui::TextUnformatted(cs.c_str()); ImGui::PopStyleColor();
            ImGui::TableSetColumnIndex(2); ImGui::PushStyleColor(ImGuiCol_Text,col); ImGui::TextUnformatted(pe.checksumOk?"OK":"MISMATCH"); ImGui::PopStyleColor();
        }

        // --- DOS Header ---
        ImGui::TableNextRow(); ImGui::TableSetColumnIndex(0);
        ImGui::PushStyleColor(ImGuiCol_Text,{0.56f,0.52f,0.68f,1});
        ImGui::TextUnformatted("[ DOS Header ]"); ImGui::PopStyleColor();

        TableRowKV3("e_magic",   "0x5A4D (MZ)",               "DOS signature");
        TableRowKV3("e_lfanew",  FmtWH(pe.dos.e_lfanew).c_str(),"PE header offset");
        TableRowKV3("e_ss",      FmtS(pe.dos.e_ss).c_str(),   "Initial SS");
        TableRowKV3("e_sp",      FmtS(pe.dos.e_sp).c_str(),   "Initial SP");
        TableRowKV3("e_ip",      FmtS(pe.dos.e_ip).c_str(),   "Initial IP");
        TableRowKV3("e_cs",      FmtS(pe.dos.e_cs).c_str(),   "Initial CS");

        // --- NT File Header ---
        ImGui::TableNextRow(); ImGui::TableSetColumnIndex(0);
        ImGui::PushStyleColor(ImGuiCol_Text,{0.56f,0.52f,0.68f,1});
        ImGui::TextUnformatted("[ NT File Header ]"); ImGui::PopStyleColor();

        TableRowKV3("Signature", "0x50450000 (PE)",             "PE magic");
        TableRowKV3("Machine",   FmtMachine(pe.fileHdr.Machine).c_str(),"Target CPU");
        TableRowKV3("Sections",  FmtDec(pe.fileHdr.NumberOfSections).c_str(),"");
        TableRowKV3("Timestamp", FmtTimestamp(pe.fileHdr.TimeDateStamp).c_str(),"Compile time");
        TableRowKV3("Characteristics", FmtS(pe.fileHdr.Characteristics).c_str(), FmtFileChars(pe.fileHdr.Characteristics).c_str());

        // --- Optional Header ---
        ImGui::TableNextRow(); ImGui::TableSetColumnIndex(0);
        ImGui::PushStyleColor(ImGuiCol_Text,{0.56f,0.52f,0.68f,1});
        ImGui::TextUnformatted("[ Optional Header ]"); ImGui::PopStyleColor();

        if(pe.is64bit){
            auto& o=pe.opt64;
            TableRowKV3("Magic",          "0x020B (PE32+)",           "64-bit PE");
            TableRowKV3("AddressOfEP",    FmtWH(o.AddressOfEntryPoint).c_str(),"Entry point RVA");
            TableRowKV3("ImageBase",      FmtQ(o.ImageBase).c_str(),  "Preferred load addr");
            TableRowKV3("SectionAlign",   FmtW(o.SectionAlignment).c_str(),"");
            TableRowKV3("FileAlign",      FmtW(o.FileAlignment).c_str(),"");
            TableRowKV3("SizeOfImage",    FmtW(o.SizeOfImage).c_str(),"");
            TableRowKV3("SizeOfHeaders",  FmtW(o.SizeOfHeaders).c_str(),"");
            TableRowKV3("SizeOfCode",     FmtW(o.SizeOfCode).c_str(), "");
            TableRowKV3("Subsystem",      FmtSubsystem(o.Subsystem).c_str(),"");
            TableRowKV3("DllChars",       FmtS(o.DllCharacteristics).c_str(),"");

            ImGui::TableNextRow(); ImGui::TableSetColumnIndex(0);
            ImGui::PushStyleColor(ImGuiCol_Text,{0.56f,0.52f,0.68f,1});
            ImGui::TextUnformatted("[ Data Directories ]"); ImGui::PopStyleColor();

            const char* dn[]={"Export","Import","Resource","Exception","Certificate","BaseReloc","Debug","Architecture","GlobalPtr","TLS","LoadConfig","BoundImport","IAT","DelayImport","CLR","Reserved"};
            for(int i=0;i<16;i++){
                auto& dd=o.DataDirectory[i];
                if(!dd.VirtualAddress&&!dd.Size) continue;
                std::string v=FmtWH(dd.VirtualAddress)+"  size="+FmtWH(dd.Size);
                TableRowKV3(dn[i],v.c_str(),"");
            }
        } else {
            auto& o=pe.opt32;
            TableRowKV3("Magic",       "0x010B (PE32)",            "32-bit PE");
            TableRowKV3("AddressOfEP", FmtWH(o.AddressOfEntryPoint).c_str(),"Entry point RVA");
            TableRowKV3("ImageBase",   FmtW(o.ImageBase).c_str(),  "Preferred load addr");
            TableRowKV3("SizeOfImage", FmtW(o.SizeOfImage).c_str(),"");
            TableRowKV3("Subsystem",   FmtSubsystem(o.Subsystem).c_str(),"");
            TableRowKV3("DllChars",    FmtS(o.DllCharacteristics).c_str(),"");
        }
        ImGui::EndTable();
    }
}

static void RenderSections() {
    if(!g_pe.valid){ImGui::TextDisabled("No file loaded.");return;}
    if(ImGui::BeginTable("secs",7,ImGuiTableFlags_Borders|ImGuiTableFlags_RowBg|ImGuiTableFlags_ScrollY|ImGuiTableFlags_Resizable)){
        ImGui::TableSetupScrollFreeze(0,1);
        ImGui::TableSetupColumn("Name",  ImGuiTableColumnFlags_WidthFixed,80);
        ImGui::TableSetupColumn("VirtAddr",ImGuiTableColumnFlags_WidthFixed,90);
        ImGui::TableSetupColumn("VirtSize",ImGuiTableColumnFlags_WidthFixed,90);
        ImGui::TableSetupColumn("RawOff",ImGuiTableColumnFlags_WidthFixed,90);
        ImGui::TableSetupColumn("RawSize",ImGuiTableColumnFlags_WidthFixed,90);
        ImGui::TableSetupColumn("Entropy",ImGuiTableColumnFlags_WidthFixed,70);
        ImGui::TableSetupColumn("Characteristics",ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableHeadersRow();
        for(auto& sec:g_pe.sections){
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            ImGui::PushStyleColor(ImGuiCol_Text,{0.60f,0.57f,0.72f,1});
            ImGui::TextUnformatted(sec.name);
            ImGui::PopStyleColor();
            ImGui::TableSetColumnIndex(1); ImGui::Text("%s",FmtHex32(sec.vaddr).c_str());
            ImGui::TableSetColumnIndex(2); ImGui::Text("%s",FmtHex32(sec.vsize).c_str());
            ImGui::TableSetColumnIndex(3); ImGui::Text("%s",FmtHex32(sec.rawOff).c_str());
            ImGui::TableSetColumnIndex(4); ImGui::Text("%s",FmtHex32(sec.rawSize).c_str());
            ImGui::TableSetColumnIndex(5);
            ImVec4 ec=EntropyColor(sec.entropy);
            ImGui::PushStyleColor(ImGuiCol_Text,ec);
            ImGui::Text("%.4f",sec.entropy);
            ImGui::PopStyleColor();
            ImGui::TableSetColumnIndex(6); ImGui::Text("%s",FmtSecChars(sec.chars).c_str());
        }
        ImGui::EndTable();
    }
}

static void RenderImports() {
    if(!g_pe.valid){ImGui::TextDisabled("No file loaded.");return;}
    if(g_pe.imports.empty()){ImGui::TextDisabled("No imports.");return;}

    // ── Toolbar ──────────────────────────────────────────────────────────────
    ImGui::SetNextItemWidth(260);
    ImGui::InputText("Filter##impf", g_importFilter, sizeof(g_importFilter));
    ImGui::SameLine();
    ImGui::Checkbox("Suspicious only", &g_showSuspiciousOnly);
    ImGui::SameLine();
    if(ImGui::Button("Export##imp")) {
        // Export all visible imports to a .txt file
        std::string flt_exp(g_importFilter);
        std::transform(flt_exp.begin(),flt_exp.end(),flt_exp.begin(),::tolower);
        std::string out;
        for(auto& dll:g_pe.imports){
            bool dllMatch=false;
            for(auto& fn:dll.funcs){
                bool susp=IsSuspiciousImport(fn.name);
                if(g_showSuspiciousOnly&&!susp) continue;
                if(!flt_exp.empty()){
                    std::string fl=fn.name; std::transform(fl.begin(),fl.end(),fl.begin(),::tolower);
                    std::string dl=dll.dll; std::transform(dl.begin(),dl.end(),dl.begin(),::tolower);
                    if(fl.find(flt_exp)==std::string::npos&&dl.find(flt_exp)==std::string::npos) continue;
                }
                if(!dllMatch){out+="["+dll.dll+"]\n";dllMatch=true;}
                char buf[256]; snprintf(buf,sizeof(buf),"  %-50s  hint=%04X  iat=%llX%s\n",fn.name.c_str(),fn.hint,(unsigned long long)fn.iat,susp?" [SUSPICIOUS]":"");
                out+=buf;
            }
        }
        // Write to file next to the PE
        std::string exportPath=g_pe.filePath+"_imports.txt";
        std::ofstream ef(exportPath); if(ef){ef<<out;ef.close();}
        ImGui::OpenPopup("##impexp");
    }
    if(ImGui::BeginPopup("##impexp")){
        ImGui::TextUnformatted("Exported to: <filename>_imports.txt"); ImGui::EndPopup();
    }
    ImGui::Separator();

    // ── Count suspicious ─────────────────────────────────────────────────────
    int suspCount=0;
    for(auto& dll:g_pe.imports) for(auto& fn:dll.funcs) if(IsSuspiciousImport(fn.name)) suspCount++;
    if(suspCount>0){
        ImGui::PushStyleColor(ImGuiCol_Text,{1.0f,0.45f,0.20f,1});
        ImGui::Text("  %d suspicious import(s) detected", suspCount);
        ImGui::PopStyleColor();
        ImGui::SameLine();
    }
    ImGui::Spacing();

    // ── DLL tree ─────────────────────────────────────────────────────────────
    std::string flt(g_importFilter);
    std::transform(flt.begin(),flt.end(),flt.begin(),::tolower);

    for(auto& dll : g_pe.imports){
        // Filter: skip DLL if none of its functions match
        bool anyVisible=false;
        for(auto& fn:dll.funcs){
            if(g_showSuspiciousOnly&&!IsSuspiciousImport(fn.name)) continue;
            if(!flt.empty()){
                std::string fl=fn.name; std::transform(fl.begin(),fl.end(),fl.begin(),::tolower);
                std::string dl=dll.dll; std::transform(dl.begin(),dl.end(),dl.begin(),::tolower);
                if(fl.find(flt)==std::string::npos&&dl.find(flt)==std::string::npos) continue;
            }
            anyVisible=true; break;
        }
        if(!anyVisible) continue;

        ImGui::PushStyleColor(ImGuiCol_Text,{0.56f,0.48f,0.70f,1});
        bool open=ImGui::TreeNodeEx(dll.dll.c_str(),ImGuiTreeNodeFlags_DefaultOpen);
        ImGui::PopStyleColor();
        if(open){
            if(ImGui::BeginTable(dll.dll.c_str(),3,ImGuiTableFlags_Borders|ImGuiTableFlags_RowBg|ImGuiTableFlags_Resizable)){
                ImGui::TableSetupColumn("Function",ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("Hint",    ImGuiTableColumnFlags_WidthFixed,60);
                ImGui::TableSetupColumn("IAT RVA", ImGuiTableColumnFlags_WidthFixed,140);
                ImGui::TableHeadersRow();
                for(auto& fn:dll.funcs){
                    bool susp=IsSuspiciousImport(fn.name);
                    if(g_showSuspiciousOnly&&!susp) continue;
                    if(!flt.empty()){
                        std::string fl=fn.name; std::transform(fl.begin(),fl.end(),fl.begin(),::tolower);
                        std::string dl=dll.dll; std::transform(dl.begin(),dl.end(),dl.begin(),::tolower);
                        if(fl.find(flt)==std::string::npos&&dl.find(flt)==std::string::npos) continue;
                    }
                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0);
                    // Highlight suspicious in orange-red
                    ImVec4 fnCol = susp ? ImVec4{0.70f,0.44f,0.33f,1} : ImVec4{0.78f,0.77f,0.81f,1};
                    ImGui::PushStyleColor(ImGuiCol_Text,fnCol);
                    bool sel=false;
                    ImGui::Selectable(fn.name.c_str(),&sel,ImGuiSelectableFlags_SpanAllColumns);
                    ImGui::PopStyleColor();
                    // Right-click context menu
                    if(ImGui::BeginPopupContextItem(fn.name.c_str())){
                        if(ImGui::MenuItem("Copy function name"))
                            ImGui::SetClipboardText(fn.name.c_str());
                        if(ImGui::MenuItem("Copy DLL name"))
                            ImGui::SetClipboardText(dll.dll.c_str());
                        char iatBuf[32]; snprintf(iatBuf,sizeof(iatBuf),"%llX",(unsigned long long)fn.iat);
                        if(ImGui::MenuItem("Copy IAT RVA"))
                            ImGui::SetClipboardText(iatBuf);
                        if(susp){
                            ImGui::Separator();
                            ImGui::PushStyleColor(ImGuiCol_Text,{0.70f,0.44f,0.33f,1});
                            ImGui::TextUnformatted("  [SUSPICIOUS]");
                            ImGui::PopStyleColor();
                        }
                        if(ImGui::MenuItem("Jump to IAT in Hex Dump")){
                            g_xrefJumpOffset=(int)RvaToOffset(g_pe,(DWORD)fn.iat);
                            g_xrefJumpTab=8; // Hex Dump tab
                        }
                        ImGui::EndPopup();
                    }
                    if(susp){ImGui::SameLine();ImGui::PushStyleColor(ImGuiCol_Text,{0.70f,0.44f,0.33f,1});ImGui::TextUnformatted(" !");ImGui::PopStyleColor();}
                    ImGui::TableSetColumnIndex(1);
                    if(!fn.byOrd) ImGui::Text("%s",FmtHex16(fn.hint).c_str());
                    else ImGui::TextDisabled("-");
                    ImGui::TableSetColumnIndex(2);
                    ImGui::Text("%s",FmtHex64(fn.iat).c_str());
                }
                ImGui::EndTable();
            }
            ImGui::TreePop();
        }
    }
}

static void RenderExports() {
    if(!g_pe.valid){ImGui::TextDisabled("No file loaded.");return;}
    if(g_pe.exports.empty()){ImGui::TextDisabled("No exports.");return;}
    ImGui::Text("DLL Name: %s  (base ordinal: %u)", g_pe.exportDllName.c_str(), g_pe.exportBase);
    ImGui::Spacing();
    if(ImGui::BeginTable("exps",4,ImGuiTableFlags_Borders|ImGuiTableFlags_RowBg|ImGuiTableFlags_ScrollY|ImGuiTableFlags_Resizable)){
        ImGui::TableSetupScrollFreeze(0,1);
        ImGui::TableSetupColumn("Name",    ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Ordinal", ImGuiTableColumnFlags_WidthFixed,65);
        ImGui::TableSetupColumn("RVA",     ImGuiTableColumnFlags_WidthFixed,100);
        ImGui::TableSetupColumn("Forward", ImGuiTableColumnFlags_WidthFixed,200);
        ImGui::TableHeadersRow();
        for(auto& ef:g_pe.exports){
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            ImGui::PushStyleColor(ImGuiCol_Text,{0.40f,0.62f,0.46f,1});
            ImGui::TextUnformatted(ef.name.c_str());
            ImGui::PopStyleColor();
            ImGui::TableSetColumnIndex(1); ImGui::Text("%u",ef.ordinal);
            ImGui::TableSetColumnIndex(2); ImGui::Text("%s",FmtHex32(ef.rva).c_str());
            ImGui::TableSetColumnIndex(3); if(ef.forwarded) ImGui::TextDisabled("%s",ef.forwardStr.c_str());
        }
        ImGui::EndTable();
    }
}

static void RenderRelocations() {
    if(!g_pe.valid){ImGui::TextDisabled("No file loaded.");return;}
    if(g_pe.relocations.empty()){ImGui::TextDisabled("No relocations.");return;}
    static const char* rtypes[]={"ABS","HIGH","LOW","HIGHLOW","HIGHADJ","ARM_MOV32","??","DIR64","??","??","??","??","??","??","??","??"};
    for(auto& blk:g_pe.relocations){
        char lbl[32]; snprintf(lbl,sizeof(lbl),"Block 0x%08X  (%zu entries)",blk.pageRva,blk.entries.size());
        if(ImGui::TreeNode(lbl)){
            if(ImGui::BeginTable("relocs",2,ImGuiTableFlags_Borders|ImGuiTableFlags_RowBg)){
                ImGui::TableSetupColumn("RVA",  ImGuiTableColumnFlags_WidthFixed,120);
                ImGui::TableSetupColumn("Type", ImGuiTableColumnFlags_WidthFixed,100);
                ImGui::TableHeadersRow();
                for(auto& e:blk.entries){
                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0); ImGui::Text("%s",FmtHex32(e.rva).c_str());
                    ImGui::TableSetColumnIndex(1); ImGui::Text("%s",(e.type<16)?rtypes[e.type]:"???");
                }
                ImGui::EndTable();
            }
            ImGui::TreePop();
        }
    }
}

static void RenderResources() {
    if(!g_pe.valid){ImGui::TextDisabled("No file loaded.");return;}
    if(g_pe.resources.empty()){ImGui::TextDisabled("No resources.");return;}
    if(ImGui::BeginTable("rsrc",3,ImGuiTableFlags_Borders|ImGuiTableFlags_RowBg|ImGuiTableFlags_ScrollY|ImGuiTableFlags_Resizable)){
        ImGui::TableSetupScrollFreeze(0,1);
        ImGui::TableSetupColumn("Name/Path",ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("RVA",      ImGuiTableColumnFlags_WidthFixed,100);
        ImGui::TableSetupColumn("Size",     ImGuiTableColumnFlags_WidthFixed,100);
        ImGui::TableHeadersRow();
        for(auto& r:g_pe.resources){
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0); ImGui::Text("%*s%s",r.depth*2,"",r.name.c_str());
            ImGui::TableSetColumnIndex(1); ImGui::Text("%s",FmtHex32(r.rva).c_str());
            ImGui::TableSetColumnIndex(2); ImGui::Text("%s",FmtDec(r.size).c_str());
        }
        ImGui::EndTable();
    }
}

static void RenderTLS() {
    if(!g_pe.valid){ImGui::TextDisabled("No file loaded.");return;}
    if(!g_pe.hasTls){ImGui::TextDisabled("No TLS directory.");return;}
    auto& t=g_pe.tls;
    if(ImGui::BeginTable("tls",2,ImGuiTableFlags_Borders|ImGuiTableFlags_RowBg)){
        ImGui::TableSetupColumn("Field",ImGuiTableColumnFlags_WidthFixed,200);
        ImGui::TableSetupColumn("Value",ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableHeadersRow();
        TableRowKV("StartAddress",   FmtHex64(t.startAddr).c_str());
        TableRowKV("EndAddress",     FmtHex64(t.endAddr).c_str());
        TableRowKV("IndexAddress",   FmtHex64(t.indexAddr).c_str());
        TableRowKV("CallbackArray",  FmtHex64(t.callbackArr).c_str());
        TableRowKV("SizeOfZeroFill", FmtDec(t.sizeOfZeroFill).c_str());
        TableRowKV("Characteristics",FmtHex32(t.characteristics).c_str());
        ImGui::EndTable();
    }
}

static void RenderDebug() {
    if(!g_pe.valid){ImGui::TextDisabled("No file loaded.");return;}
    if(g_pe.debugDirs.empty()){ImGui::TextDisabled("No debug directories.");return;}
    for(auto& de:g_pe.debugDirs){
        char lbl[64]; snprintf(lbl,sizeof(lbl),"[%s]  ts=%s",de.typeName.c_str(),FmtHex32(de.timeDateStamp).c_str());
        if(ImGui::TreeNodeEx(lbl,ImGuiTreeNodeFlags_DefaultOpen)){
            if(ImGui::BeginTable("dbge",2,ImGuiTableFlags_Borders|ImGuiTableFlags_RowBg)){
                ImGui::TableSetupColumn("Field",ImGuiTableColumnFlags_WidthFixed,160);
                ImGui::TableSetupColumn("Value",ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableHeadersRow();
                TableRowKV("Type",       de.typeName.c_str());
                TableRowKV("Timestamp",  FmtTimestamp(de.timeDateStamp).c_str());
                TableRowKV("Version",    (std::to_string(de.majorVer)+"."+std::to_string(de.minorVer)).c_str());
                TableRowKV("SizeOfData", FmtHex32(de.sizeOfData).c_str());
                TableRowKV("RawDataPtr", FmtHex32(de.ptrToRawData).c_str());
                if(!de.pdbPath.empty()) TableRowKV("PDB Path",de.pdbPath.c_str());
                ImGui::EndTable();
            }
            ImGui::TreePop();
        }
    }
}

static void RenderHexDump() {
    if(!g_pe.valid){ImGui::TextDisabled("No file loaded.");return;}
    static int hexOffset=0;
    static int hexLen=4096;
    bool rebuild=false;

    // Handle cross-ref jump from other tabs
    if(g_xrefJumpTab==8 && g_xrefJumpOffset>=0){
        hexOffset=g_xrefJumpOffset;
        hexOffset=max(0,min(hexOffset,(int)g_pe.data.size()));
        rebuild=true;
        g_xrefJumpOffset=-1; g_xrefJumpTab=-1;
    }

    // ── Toolbar ──────────────────────────────────────────────────────────────
    ImGui::SetNextItemWidth(120);
    if(ImGui::InputInt("Offset##hxoff", &hexOffset, 16, 256, ImGuiInputTextFlags_CharsHexadecimal)) rebuild=true;
    ImGui::SameLine();
    ImGui::SetNextItemWidth(100);
    if(ImGui::InputInt("Length##hxlen", &hexLen, 256, 1024)) rebuild=true;
    ImGui::SameLine();
    if(ImGui::Button("Refresh")) rebuild=true;
    ImGui::SameLine();
    if(ImGui::Button("Copy All"))
        ImGui::SetClipboardText(g_hexText.c_str());

    // ── Patch controls ────────────────────────────────────────────────────────
    ImGui::Separator();
    ImGui::PushStyleColor(ImGuiCol_Text,{0.72f,0.63f,0.36f,1});
    ImGui::TextUnformatted("Patch Bytes");
    ImGui::PopStyleColor();
    ImGui::SameLine();
    ImGui::SetNextItemWidth(120);
    ImGui::InputInt("Offset##poff", &g_patchOffset, 1, 16, ImGuiInputTextFlags_CharsHexadecimal);
    ImGui::SameLine();
    ImGui::SetNextItemWidth(300);
    ImGui::InputText("Bytes (hex, space-sep)##pb", g_patchBytes, sizeof(g_patchBytes));
    ImGui::SameLine();
    if(ImGui::Button("Apply Patch")){
        // Parse space-separated hex bytes and apply to g_pe.data
        std::istringstream ss(g_patchBytes);
        std::string tok; int off=g_patchOffset;
        bool ok=true;
        std::vector<BYTE> bytes;
        while(ss>>tok){
            try{ bytes.push_back((BYTE)std::stoul(tok,nullptr,16)); }
            catch(...){ ok=false; break; }
        }
        if(ok&&!bytes.empty()&&off>=0&&(size_t)(off+bytes.size())<=g_pe.data.size()){
            for(size_t bi=0;bi<bytes.size();bi++) g_pe.data[off+bi]=bytes[bi];
            g_patchDirty=true; rebuild=true;
            ImGui::OpenPopup("##patchok");
        } else {
            ImGui::OpenPopup("##patcherr");
        }
    }
    ImGui::SameLine();
    if(g_patchDirty){
        if(ImGui::Button("Save Patched File")){
            // Save to <original>_patched.exe
            std::string savePath=g_pe.filePath+"_patched.exe";
            std::ofstream sf(savePath,std::ios::binary);
            if(sf){sf.write((char*)g_pe.data.data(),g_pe.data.size());sf.close();}
            ImGui::OpenPopup("##savepatch");
        }
        ImGui::SameLine();
        ImGui::PushStyleColor(ImGuiCol_Text,{0.70f,0.44f,0.33f,1});
        ImGui::TextUnformatted("[modified]");
        ImGui::PopStyleColor();
    }
    if(ImGui::BeginPopup("##patchok")){ImGui::TextUnformatted("Patch applied.");ImGui::EndPopup();}
    if(ImGui::BeginPopup("##patcherr")){ImGui::PushStyleColor(ImGuiCol_Text,{0.68f,0.40f,0.40f,1});ImGui::TextUnformatted("Invalid bytes or out-of-bounds.");ImGui::PopStyleColor();ImGui::EndPopup();}
    if(ImGui::BeginPopup("##savepatch")){ImGui::TextUnformatted("Saved as: <file>_patched.exe");ImGui::EndPopup();}

    if(rebuild){
        hexOffset=max(0,min(hexOffset,(int)g_pe.data.size()));
        hexLen=max(256,min(hexLen,65536));
        g_hexText=BuildHexText(g_pe,(DWORD)hexOffset,(DWORD)hexLen);
    }

    ImGui::Separator();
    ImGui::PushFont(ImGui::GetIO().Fonts->Fonts.Size>1?ImGui::GetIO().Fonts->Fonts[1]:ImGui::GetIO().Fonts->Fonts[0]);
    ImGui::PushStyleColor(ImGuiCol_Text,{0.52f,0.65f,0.47f,1});
    ImGui::InputTextMultiline("##hex",const_cast<char*>(g_hexText.c_str()),g_hexText.size()+1,
        ImVec2(-1,-1),ImGuiInputTextFlags_ReadOnly);
    ImGui::PopStyleColor();
    ImGui::PopFont();
}

static void RenderDisasm() {
    if(!g_pe.valid){ImGui::TextDisabled("No file loaded.");return;}
    if(g_disasm.empty()){ImGui::TextDisabled("No disassembly.");return;}

    // ── Toolbar ──────────────────────────────────────────────────────────────
    ImGui::SetNextItemWidth(260);
    ImGui::InputText("Search##df", g_disasmFilter, sizeof(g_disasmFilter));
    ImGui::SameLine();
    ImGui::SetNextItemWidth(120);
    ImGui::InputInt("Jump to RVA##djmp", &g_disasmJumpRva, 0, 0, ImGuiInputTextFlags_CharsHexadecimal);
    ImGui::SameLine();
    if(ImGui::Button("Go##djmpgo")) g_disasmJumpPending=true;
    ImGui::SameLine();
    if(ImGui::Button("Export##dexp")){
        std::string out;
        for(auto& ins:g_disasm){
            char buf[256];
            snprintf(buf,sizeof(buf),"%08X  %-24s  %-10s  %s\n",ins.rva,ins.bytes.c_str(),ins.mnemonic.c_str(),ins.operands.c_str());
            out+=buf;
        }
        std::string exportPath=g_pe.filePath+"_disasm.asm";
        std::ofstream ef(exportPath); if(ef){ef<<out;ef.close();}
        ImGui::OpenPopup("##dexp_ok");
    }
    if(ImGui::BeginPopup("##dexp_ok")){ImGui::TextUnformatted("Exported to: <file>_disasm.asm");ImGui::EndPopup();}
    ImGui::Separator();

    // Build filtered index - rebuild when filter or disasm contents change
    static std::vector<int> g_disasmFiltered;
    static std::string g_disasmLastFilter;
    static size_t g_disasmLastSize=0;
    std::string flt(g_disasmFilter);
    std::transform(flt.begin(),flt.end(),flt.begin(),::tolower);
    if(flt!=g_disasmLastFilter || g_disasm.size()!=g_disasmLastSize){
        g_disasmLastFilter=flt; g_disasmLastSize=g_disasm.size(); g_disasmFiltered.clear();
        for(int i=0;i<(int)g_disasm.size();i++){
            if(flt.empty()){g_disasmFiltered.push_back(i);continue;}
            std::string row=g_disasm[i].mnemonic+" "+g_disasm[i].operands+" "+g_disasm[i].bytes;
            std::transform(row.begin(),row.end(),row.begin(),::tolower);
            if(row.find(flt)!=std::string::npos) g_disasmFiltered.push_back(i);
        }
    }

    // Find row index to scroll to for jump
    static int g_disasmScrollTo=-1;
    if(g_disasmJumpPending){
        g_disasmJumpPending=false;
        for(int i=0;i<(int)g_disasm.size();i++){
            if(g_disasm[i].rva>=(DWORD)g_disasmJumpRva){
                // find its position in filtered list
                for(int j=0;j<(int)g_disasmFiltered.size();j++){
                    if(g_disasmFiltered[j]==i){ g_disasmScrollTo=j; break; }
                }
                break;
            }
        }
    }

    if(ImGui::BeginTable("disasm",4,ImGuiTableFlags_Borders|ImGuiTableFlags_RowBg|ImGuiTableFlags_ScrollY|ImGuiTableFlags_SizingFixedFit)){
        ImGui::TableSetupScrollFreeze(0,1);
        ImGui::TableSetupColumn("RVA",     ImGuiTableColumnFlags_WidthFixed,90);
        ImGui::TableSetupColumn("Bytes",   ImGuiTableColumnFlags_WidthFixed,170);
        ImGui::TableSetupColumn("Mnemonic",ImGuiTableColumnFlags_WidthFixed,90);
        ImGui::TableSetupColumn("Operands",ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableHeadersRow();

        ImGuiListClipper clipper; clipper.Begin((int)g_disasmFiltered.size());
        while(clipper.Step()){
            for(int c=clipper.DisplayStart;c<clipper.DisplayEnd;c++){
                int i=g_disasmFiltered[c];
                auto& ins=g_disasm[i];
                bool isSelected=(g_disasmSelRow==i);

                ImGui::TableNextRow();

                // Scroll to row if needed
                if(g_disasmScrollTo==c){
                    ImGui::SetScrollHereY(0.25f);
                    g_disasmScrollTo=-1;
                }

                ImGui::TableSetColumnIndex(0);
                ImGui::PushStyleColor(ImGuiCol_Text,{0.56f,0.52f,0.68f,1});
                char rvaLbl[32]; snprintf(rvaLbl,sizeof(rvaLbl),"%08X##r%d",ins.rva,i);
                if(ImGui::Selectable(rvaLbl,isSelected,
                    ImGuiSelectableFlags_SpanAllColumns|ImGuiSelectableFlags_AllowOverlap)){
                    g_disasmSelRow=(g_disasmSelRow==i)?-1:i;
                }
                ImGui::PopStyleColor();

                // Right-click context menu
                if(ImGui::BeginPopupContextItem()){
                    // Copy options
                    if(ImGui::MenuItem("Copy RVA")){
                        char buf[16]; snprintf(buf,sizeof(buf),"%08X",ins.rva);
                        ImGui::SetClipboardText(buf);
                    }
                    if(ImGui::MenuItem("Copy bytes"))
                        ImGui::SetClipboardText(ins.bytes.c_str());
                    if(ImGui::MenuItem("Copy instruction")){
                        std::string line=ins.mnemonic;
                        if(!ins.operands.empty()) line+=" "+ins.operands;
                        ImGui::SetClipboardText(line.c_str());
                    }
                    if(ImGui::MenuItem("Copy full line")){
                        char buf[256];
                        snprintf(buf,sizeof(buf),"%08X  %-24s  %-10s  %s",ins.rva,ins.bytes.c_str(),ins.mnemonic.c_str(),ins.operands.c_str());
                        ImGui::SetClipboardText(buf);
                    }
                    ImGui::Separator();
                    // Follow / cross-ref
                    if(ImGui::MenuItem("Follow in Hex Dump")){
                        g_xrefJumpOffset=(int)ins.offset;
                        g_xrefJumpTab=8;
                    }
                    // If operands look like an RVA, offer to jump there
                    if(!ins.operands.empty()){
                        try{
                            DWORD targetRva=(DWORD)std::stoul(ins.operands,nullptr,16);
                            if(targetRva>0&&targetRva<0x10000000){
                                if(ImGui::MenuItem("Jump to operand RVA")){
                                    g_disasmJumpRva=(int)targetRva;
                                    g_disasmJumpPending=true;
                                }
                            }
                        } catch(...){}
                    }
                    ImGui::EndPopup();
                }

                ImGui::TableSetColumnIndex(1);
                ImGui::PushStyleColor(ImGuiCol_Text,{0.42f,0.40f,0.48f,1});
                ImGui::TextUnformatted(ins.bytes.c_str());
                ImGui::PopStyleColor();

                ImGui::TableSetColumnIndex(2);
                ImVec4 mc={0.78f,0.77f,0.81f,1};
                if(ins.mnemonic=="call"||ins.mnemonic=="jmp"||ins.mnemonic=="jmp short") mc={1.0f,0.70f,0.30f,1};
                else if(ins.mnemonic.size()>0&&ins.mnemonic[0]=='j') mc={0.90f,0.85f,0.30f,1};
                else if(ins.mnemonic=="ret"||ins.mnemonic=="leave") mc={1.0f,0.40f,0.40f,1};
                else if(ins.mnemonic=="nop"||ins.mnemonic=="int3") mc={0.45f,0.50f,0.55f,1};
                ImGui::PushStyleColor(ImGuiCol_Text,mc);
                ImGui::TextUnformatted(ins.mnemonic.c_str());
                ImGui::PopStyleColor();

                ImGui::TableSetColumnIndex(3);
                ImGui::TextUnformatted(ins.operands.c_str());
            }
        }
        ImGui::EndTable();
    }
}

static void RenderStrings() {
    if(!g_pe.valid){ImGui::TextDisabled("No file loaded.");return;}
    ImGui::SetNextItemWidth(300);
    ImGui::InputText("Filter", g_strFilter, sizeof(g_strFilter));
    ImGui::SameLine();
    ImGui::TextDisabled("%zu total", g_pe.strings.size());
    ImGui::Separator();
    // collect matching strings (outside table so export button can access filtered)
    static std::vector<int> filtered;
    static std::string lastFilter;
    {
        std::string flt(g_strFilter);
        std::transform(flt.begin(),flt.end(),flt.begin(),tolower);
        if(flt!=lastFilter){
            lastFilter=flt; filtered.clear();
            for(int i=0;i<(int)g_pe.strings.size();i++){
                if(flt.empty()){filtered.push_back(i);continue;}
                std::string sl=g_pe.strings[i];
                std::transform(sl.begin(),sl.end(),sl.begin(),tolower);
                if(sl.find(flt)!=std::string::npos) filtered.push_back(i);
            }
        }
    } // end filter update scope
    if(ImGui::BeginTable("strs",3,ImGuiTableFlags_Borders|ImGuiTableFlags_RowBg|ImGuiTableFlags_ScrollY|ImGuiTableFlags_Resizable)){
        ImGui::TableSetupScrollFreeze(0,1);
        ImGui::TableSetupColumn("#",    ImGuiTableColumnFlags_WidthFixed,50);
        ImGui::TableSetupColumn("Type", ImGuiTableColumnFlags_WidthFixed,45);
        ImGui::TableSetupColumn("String",ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableHeadersRow();
        ImGuiListClipper clipper;
        clipper.Begin((int)filtered.size());
        while(clipper.Step()){
            for(int c=clipper.DisplayStart;c<clipper.DisplayEnd;c++){
                int i=filtered[c];
                auto& s=g_pe.strings[i];
                bool isW=(s.size()>4&&s[0]=='['&&s[1]=='W'&&s[2]==']');
                const char* disp=isW?s.c_str()+4:s.c_str();
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0); ImGui::Text("%d",c+1);
                ImGui::TableSetColumnIndex(1);
                if(isW){ ImGui::PushStyleColor(ImGuiCol_Text,{0.63f,0.60f,0.74f,1}); ImGui::TextUnformatted("W"); ImGui::PopStyleColor(); }
                else   { ImGui::PushStyleColor(ImGuiCol_Text,{0.42f,0.40f,0.48f,1}); ImGui::TextUnformatted("A"); ImGui::PopStyleColor(); }
                ImGui::TableSetColumnIndex(2);
                char selId[32]; snprintf(selId,sizeof(selId),"##s%d",i);
                bool dummy=false;
                ImGui::Selectable(disp,&dummy,ImGuiSelectableFlags_SpanAllColumns);
                if(ImGui::BeginPopupContextItem(selId)){
                    if(ImGui::MenuItem("Copy string"))
                        ImGui::SetClipboardText(disp);
                    ImGui::EndPopup();
                }
            }
        }
        ImGui::EndTable();
    }
    // Export button
    ImGui::Spacing();
    if(ImGui::Button("Export Strings to File")){
        std::string out;
        std::string flt2(g_strFilter);
        std::transform(flt2.begin(),flt2.end(),flt2.begin(),::tolower);
        for(int idx : filtered){
            auto& s=g_pe.strings[idx];
            bool isW=(s.size()>4&&s[0]=='['&&s[1]=='W'&&s[2]==']');
            out+=(isW?"[W] ":"[A] ");
            out+=(isW?s.c_str()+4:s.c_str());
            out+="\n";
        }
        std::string ePath=g_pe.filePath+"_strings.txt";
        std::ofstream ef(ePath); if(ef){ef<<out;ef.close();}
        ImGui::OpenPopup("##strexp");
    }
    if(ImGui::BeginPopup("##strexp")){ImGui::TextUnformatted("Exported to: <file>_strings.txt");ImGui::EndPopup();}
}

static void RenderEntropy() {
    if(!g_pe.valid||g_pe.sections.empty()){ImGui::TextDisabled("No file loaded.");return;}
    ImVec2 canvas=ImGui::GetContentRegionAvail();
    ImDrawList* dl=ImGui::GetWindowDrawList();
    ImVec2 p=ImGui::GetCursorScreenPos();
    float labelW=160, barMaxW=canvas.x-labelW-80, rowH=28, pad=6;
    float y=p.y;
    for(auto& sec:g_pe.sections){
        // Label
        ImGui::SetCursorScreenPos({p.x,y+4});
        char lbl[32]; snprintf(lbl,sizeof(lbl),"%-8s  %.4f",sec.name,sec.entropy);
        ImGui::PushStyleColor(ImGuiCol_Text,EntropyColor(sec.entropy));
        ImGui::TextUnformatted(lbl);
        ImGui::PopStyleColor();
        // Bar background
        float bx=p.x+labelW; float by=y+4;
        dl->AddRectFilled({bx,by},{bx+barMaxW,by+rowH-8},{IM_COL32(30,34,44,255)});
        // Bar fill
        float bw=(float)(sec.entropy/8.0)*barMaxW;
        ImVec4 ec=EntropyColor(sec.entropy);
        dl->AddRectFilled({bx,by},{bx+bw,by+rowH-8},IM_COL32((int)(ec.x*255),(int)(ec.y*255),(int)(ec.z*255),200));
        // Border
        dl->AddRect({bx,by},{bx+barMaxW,by+rowH-8},{IM_COL32(55,60,80,255)});
        y+=rowH+pad;
    }
    // advance cursor past bars
    ImGui::Dummy({canvas.x, y-p.y});
    // Legend
    ImGui::Spacing(); ImGui::Separator(); ImGui::Spacing();
    struct {double e;const char* lbl;} legend[]={{0.5,"< 1  Low"},{2.5,"1-4  Normal"},{5.0,"4-6  High"},{6.5,"6-7  Compressed"},{7.5,"> 7  Encrypted"}};
    for(auto& l:legend){
        ImVec4 c=EntropyColor(l.e);
        ImGui::PushStyleColor(ImGuiCol_Text,c);
        ImGui::Bullet(); ImGui::SameLine();
        ImGui::TextUnformatted(l.lbl);
        ImGui::PopStyleColor();
        ImGui::SameLine(0,20);
    }
}

// ──────────────────────────────────────────────────────────────────────────────
//  ImGui style setup  (x64dbg-like dark theme)
// ──────────────────────────────────────────────────────────────────────────────
static void SetupStyle() {
    // Palette reference: Apophenia charcoal theme
    // Backgrounds: deep warm charcoal, near-zero saturation
    // Text: warm off-white, muted — not cool blue-white
    // Accent: desaturated violet-gray for highlights only
    // No bright colors anywhere — every hue is pulled toward gray

    ImGuiStyle& s=ImGui::GetStyle();
    s.WindowPadding     = {8,8};
    s.FramePadding      = {6,4};
    s.ItemSpacing       = {6,4};
    s.ItemInnerSpacing  = {4,4};
    s.ScrollbarSize     = 10;
    s.GrabMinSize       = 6;
    s.WindowRounding    = 0;
    s.ChildRounding     = 0;
    s.FrameRounding     = 1;
    s.ScrollbarRounding = 1;
    s.GrabRounding      = 1;
    s.TabRounding       = 0;
    s.WindowBorderSize  = 1;
    s.FrameBorderSize   = 0;
    s.TabBorderSize     = 0;

    ImVec4* c=s.Colors;
    // ── Backgrounds ──────────────────────────────────────────────
    c[ImGuiCol_WindowBg]            = {0.098f,0.094f,0.106f,1};   // #191820 deep charcoal
    c[ImGuiCol_ChildBg]             = {0.086f,0.082f,0.094f,1};   // #161519 slightly darker
    c[ImGuiCol_PopupBg]             = {0.110f,0.106f,0.122f,0.98f};
    c[ImGuiCol_ModalWindowDimBg]    = {0,0,0,0.55f};

    // ── Borders ───────────────────────────────────────────────────
    c[ImGuiCol_Border]              = {0.165f,0.157f,0.188f,1};   // #2A2830 subtle
    c[ImGuiCol_BorderShadow]        = {0,0,0,0};

    // ── Frame (inputs, checkboxes) ────────────────────────────────
    c[ImGuiCol_FrameBg]             = {0.118f,0.114f,0.133f,1};   // #1E1D22
    c[ImGuiCol_FrameBgHovered]      = {0.145f,0.141f,0.165f,1};
    c[ImGuiCol_FrameBgActive]       = {0.169f,0.165f,0.196f,1};

    // ── Title / Menubar ───────────────────────────────────────────
    c[ImGuiCol_TitleBg]             = {0.071f,0.067f,0.078f,1};   // #121116
    c[ImGuiCol_TitleBgActive]       = {0.082f,0.078f,0.094f,1};   // #151418
    c[ImGuiCol_TitleBgCollapsed]    = {0.071f,0.067f,0.078f,1};
    c[ImGuiCol_MenuBarBg]           = {0.082f,0.078f,0.094f,1};

    // ── Scrollbar ─────────────────────────────────────────────────
    c[ImGuiCol_ScrollbarBg]         = {0.071f,0.067f,0.078f,1};
    c[ImGuiCol_ScrollbarGrab]       = {0.180f,0.173f,0.208f,1};   // muted violet-gray
    c[ImGuiCol_ScrollbarGrabHovered]= {0.216f,0.208f,0.251f,1};
    c[ImGuiCol_ScrollbarGrabActive] = {0.255f,0.247f,0.298f,1};

    // ── Interactive accent (violet-gray — used sparingly) ─────────
    c[ImGuiCol_CheckMark]           = {0.565f,0.525f,0.690f,1};   // muted violet
    c[ImGuiCol_SliderGrab]          = {0.416f,0.392f,0.518f,1};
    c[ImGuiCol_SliderGrabActive]    = {0.510f,0.482f,0.627f,1};

    // ── Buttons ───────────────────────────────────────────────────
    c[ImGuiCol_Button]              = {0.145f,0.141f,0.165f,1};   // barely raised
    c[ImGuiCol_ButtonHovered]       = {0.200f,0.192f,0.235f,1};
    c[ImGuiCol_ButtonActive]        = {0.247f,0.239f,0.298f,1};

    // ── Header (selectable/tree rows) ────────────────────────────
    c[ImGuiCol_Header]              = {0.173f,0.165f,0.204f,1};
    c[ImGuiCol_HeaderHovered]       = {0.208f,0.200f,0.247f,1};
    c[ImGuiCol_HeaderActive]        = {0.247f,0.235f,0.294f,1};

    // ── Separator ─────────────────────────────────────────────────
    c[ImGuiCol_Separator]           = {0.157f,0.153f,0.180f,1};
    c[ImGuiCol_SeparatorHovered]    = {0.220f,0.212f,0.255f,1};
    c[ImGuiCol_SeparatorActive]     = {0.255f,0.247f,0.306f,1};

    // ── Resize grip ───────────────────────────────────────────────
    c[ImGuiCol_ResizeGrip]          = {0.180f,0.173f,0.212f,0.4f};
    c[ImGuiCol_ResizeGripHovered]   = {0.247f,0.235f,0.298f,0.7f};
    c[ImGuiCol_ResizeGripActive]    = {0.310f,0.298f,0.376f,1};

    // ── Tabs ──────────────────────────────────────────────────────
    c[ImGuiCol_Tab]                 = {0.086f,0.082f,0.098f,1};   // inactive — almost bg
    c[ImGuiCol_TabHovered]          = {0.188f,0.180f,0.224f,1};
    c[ImGuiCol_TabActive]           = {0.157f,0.153f,0.196f,1};   // active — subtle lift
    c[ImGuiCol_TabUnfocused]        = {0.086f,0.082f,0.098f,1};
    c[ImGuiCol_TabUnfocusedActive]  = {0.125f,0.122f,0.153f,1};

    // ── Tables ───────────────────────────────────────────────────
    c[ImGuiCol_TableHeaderBg]       = {0.071f,0.067f,0.082f,1};   // darkest row
    c[ImGuiCol_TableBorderLight]    = {0.133f,0.129f,0.157f,1};
    c[ImGuiCol_TableBorderStrong]   = {0.165f,0.157f,0.192f,1};
    c[ImGuiCol_TableRowBg]          = {0.098f,0.094f,0.110f,0};   // transparent = WindowBg
    c[ImGuiCol_TableRowBgAlt]       = {1,1,1,0.022f};             // very subtle stripe

    // ── Text ──────────────────────────────────────────────────────
    c[ImGuiCol_Text]                = {0.780f,0.765f,0.808f,1};   // #C7C3CE warm off-white
    c[ImGuiCol_TextDisabled]        = {0.318f,0.306f,0.365f,1};   // #514E5D

    // ── Misc ──────────────────────────────────────────────────────
    c[ImGuiCol_NavHighlight]        = {0.416f,0.392f,0.518f,1};
    c[ImGuiCol_DragDropTarget]      = {0.416f,0.392f,0.518f,0.9f};
}

// ──────────────────────────────────────────────────────────────────────────────
//  DirectX11 helpers
// ──────────────────────────────────────────────────────────────────────────────
static bool CreateD3D(HWND hWnd) {
    DXGI_SWAP_CHAIN_DESC sd={};
    sd.BufferCount=2; sd.BufferDesc.Width=0; sd.BufferDesc.Height=0;
    sd.BufferDesc.Format=DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferDesc.RefreshRate={60,1};
    sd.Flags=DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
    sd.BufferUsage=DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow=hWnd; sd.SampleDesc.Count=1;
    sd.Windowed=TRUE; sd.SwapEffect=DXGI_SWAP_EFFECT_DISCARD;
    UINT flags=0;
    D3D_FEATURE_LEVEL fl; const D3D_FEATURE_LEVEL fls[]={D3D_FEATURE_LEVEL_11_0,D3D_FEATURE_LEVEL_10_0};
    if(FAILED(D3D11CreateDeviceAndSwapChain(nullptr,D3D_DRIVER_TYPE_HARDWARE,nullptr,flags,fls,2,D3D11_SDK_VERSION,&sd,&g_pSwapChain,&g_pd3dDevice,&fl,&g_pd3dCtx)))
        return false;
    ID3D11Texture2D* pBack=nullptr;
    g_pSwapChain->GetBuffer(0,IID_PPV_ARGS(&pBack));
    g_pd3dDevice->CreateRenderTargetView(pBack,nullptr,&g_pRTV);
    pBack->Release();
    return true;
}
static void CleanupD3D() {
    if(g_pRTV){g_pRTV->Release();g_pRTV=nullptr;}
    if(g_pSwapChain){g_pSwapChain->Release();g_pSwapChain=nullptr;}
    if(g_pd3dCtx){g_pd3dCtx->Release();g_pd3dCtx=nullptr;}
    if(g_pd3dDevice){g_pd3dDevice->Release();g_pd3dDevice=nullptr;}
}
static void ResizeRTV() {
    if(g_pRTV){g_pRTV->Release();g_pRTV=nullptr;}
    g_pSwapChain->ResizeBuffers(0,0,0,DXGI_FORMAT_UNKNOWN,0);
    ID3D11Texture2D* pBack=nullptr;
    g_pSwapChain->GetBuffer(0,IID_PPV_ARGS(&pBack));
    g_pd3dDevice->CreateRenderTargetView(pBack,nullptr,&g_pRTV);
    pBack->Release();
}

// ImGui forward decl
extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND,UINT,WPARAM,LPARAM);

static LRESULT CALLBACK WndProc(HWND hWnd,UINT msg,WPARAM wParam,LPARAM lParam){
    // Handle WM_DROPFILES BEFORE ImGui — ImGui_ImplWin32_WndProcHandler returns
    // true for messages it doesn't handle, which inadvertently swallows WM_DROPFILES
    // before it can reach our switch block. Intercepting here fixes drag & drop.
    if(msg==WM_DROPFILES){
        HDROP hd=(HDROP)wParam;
        wchar_t wpath[MAX_PATH]={};
        DragQueryFileW(hd,0,wpath,MAX_PATH);
        DragFinish(hd);
        char path[MAX_PATH]={};
        WideCharToMultiByte(CP_UTF8,0,wpath,-1,path,MAX_PATH,nullptr,nullptr);
        LoadFile(path);
        return 0;
    }
    if(ImGui_ImplWin32_WndProcHandler(hWnd,msg,wParam,lParam)) return true;
    switch(msg){
    case WM_SIZE: if(g_pd3dDevice&&wParam!=SIZE_MINIMIZED) ResizeRTV(); return 0;
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(hWnd,msg,wParam,lParam);
}

// ──────────────────────────────────────────────────────────────────────────────
//  Main render loop
// ──────────────────────────────────────────────────────────────────────────────
static void RenderFrame() {
    ImGui_ImplDX11_NewFrame();
    ImGui_ImplWin32_NewFrame();
    ImGui::NewFrame();

    // Full-window dockspace
    ImGuiViewport* vp=ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(vp->WorkPos);
    ImGui::SetNextWindowSize(vp->WorkSize);
    // ImGui::SetNextWindowViewport(vp->ID); // requires docking branch
    ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding,0);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize,0);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding,{0,0});
    ImGui::Begin("##root",nullptr,
        ImGuiWindowFlags_NoTitleBar|ImGuiWindowFlags_NoResize|ImGuiWindowFlags_NoMove|
        ImGuiWindowFlags_NoScrollbar|ImGuiWindowFlags_NoCollapse|
        ImGuiWindowFlags_MenuBar|ImGuiWindowFlags_NoBringToFrontOnFocus);
    ImGui::PopStyleVar(3);

    // ── Menu bar ──────────────────────────────────────────────────
    if(ImGui::BeginMenuBar()){

        // ── File ─────────────────────────────────────────────────
        if(ImGui::BeginMenu("File")){
            if(ImGui::MenuItem("Open...", "Ctrl+O")) OpenFileDlg();
            if(ImGui::MenuItem("Close",nullptr,false,g_pe.valid)) g_pe=PEInfo{};
            ImGui::Separator();
            if(ImGui::MenuItem("Exit","Alt+F4")) PostQuitMessage(0);
            ImGui::EndMenu();
        }

        // ── Tools ────────────────────────────────────────────────
        if(ImGui::BeginMenu("Tools")){
            if(ImGui::MenuItem("Verify Checksum",nullptr,false,g_pe.valid)){
                char msg[256];
                snprintf(msg,sizeof(msg),
                    "Stored:   0x%08X\nComputed: 0x%08X\n\n%s",
                    g_pe.storedChecksum, g_pe.computedChecksum,
                    g_pe.checksumOk?"[OK] Checksum valid.":"[!!] MISMATCH - file may be modified.");
                MessageBoxA(g_hWnd,msg,"Checksum",MB_ICONINFORMATION);
            }
            if(ImGui::MenuItem("Packer / Signature",nullptr,false,g_pe.valid)){
                std::string msg="Detected: "+g_pe.packer+"\n\nSections:\n";
                for(auto& s:g_pe.sections){char e[64];snprintf(e,sizeof(e),"  %-8s  %.4f  %s\n",s.name,s.entropy,s.entropy>7.2?"[HIGH]":s.entropy>6.0?"[Elevated]":"[Normal]");msg+=e;}
                MessageBoxA(g_hWnd,msg.c_str(),"Packer Detection",MB_ICONINFORMATION);
            }
            ImGui::Separator();
            if(ImGui::MenuItem("Threat Summary",nullptr,false,g_pe.valid))   g_showThreat=true;
            if(ImGui::MenuItem("Export Full Report",nullptr,false,g_pe.valid)) g_showReport=true;
            ImGui::EndMenu();
        }

        // ── Analysis ─────────────────────────────────────────────
        if(ImGui::BeginMenu("Analysis")){
            if(ImGui::MenuItem("Jump to Entry Point",nullptr,false,g_pe.valid)){
                g_requestedTab=9;
                g_disasmJumpRva=0; g_disasmJumpPending=true;
            }
            if(ImGui::MenuItem("Find Suspicious Imports",nullptr,false,g_pe.valid)){
                g_requestedTab=2;
                g_showSuspiciousOnly=true;
            }
            if(ImGui::MenuItem("High Entropy Sections",nullptr,false,g_pe.valid))
                g_requestedTab=11;
            ImGui::Separator();
            if(ImGui::MenuItem("Search Strings...",nullptr,false,g_pe.valid)){
                g_requestedTab=10;
                memset(g_strFilter,0,sizeof(g_strFilter));
            }
            ImGui::EndMenu();
        }

        // ── View ─────────────────────────────────────────────────
        if(ImGui::BeginMenu("View")){
            ImGui::MenuItem("Status Bar", nullptr, &g_statusBar);
            ImGui::Separator();
            if(ImGui::MenuItem("Headers"))     g_requestedTab=0;
            if(ImGui::MenuItem("Sections"))    g_requestedTab=1;
            if(ImGui::MenuItem("Imports"))     g_requestedTab=2;
            if(ImGui::MenuItem("Exports"))     g_requestedTab=3;
            if(ImGui::MenuItem("Relocations")) g_requestedTab=4;
            if(ImGui::MenuItem("Resources"))   g_requestedTab=5;
            if(ImGui::MenuItem("TLS"))         g_requestedTab=6;
            if(ImGui::MenuItem("Debug"))       g_requestedTab=7;
            if(ImGui::MenuItem("Hex Dump"))    g_requestedTab=8;
            if(ImGui::MenuItem("Disasm"))      g_requestedTab=9;
            if(ImGui::MenuItem("Strings"))     g_requestedTab=10;
            if(ImGui::MenuItem("Entropy"))     g_requestedTab=11;
            ImGui::EndMenu();
        }

        // ── Options ──────────────────────────────────────────────
        if(ImGui::BeginMenu("Options")){
            if(ImGui::MenuItem("Settings...")) g_showOptions=true;
            ImGui::EndMenu();
        }

        // ── Help ─────────────────────────────────────────────────
        if(ImGui::BeginMenu("Help")){
            if(ImGui::MenuItem("Keyboard Shortcuts")) g_showKeys=true;
            if(ImGui::MenuItem("About rat64pe"))      g_showAbout=true;
            ImGui::EndMenu();
        }

        // ── Status bar right side ─────────────────────────────────
        if(g_statusBar){
            if(g_pe.valid){
                ImGui::SetCursorPosX(ImGui::GetContentRegionMax().x - 500);
                ImGui::PushStyleColor(ImGuiCol_Text,{0.56f,0.52f,0.68f,1});
                size_t sl=g_pe.filePath.rfind('\\');
                std::string fname=(sl!=std::string::npos)?g_pe.filePath.substr(sl+1):g_pe.filePath;
                ImGui::Text("%s", fname.c_str());
                ImGui::PopStyleColor();
                ImGui::SameLine(0,12);
                ImGui::TextDisabled("%s  |  %s bytes  |  %zu secs  |  %zu DLLs  |  %s",
                    g_pe.is64bit?"PE32+":"PE32",
                    FmtDec(g_pe.data.size()).c_str(),
                    g_pe.sections.size(), g_pe.imports.size(),
                    g_pe.checksumOk?"CK:OK":"CK:MISMATCH");
            } else {
                ImGui::SetCursorPosX(ImGui::GetContentRegionMax().x - 280);
                ImGui::TextDisabled("No file loaded - drag & drop or File > Open");
            }
        }
        ImGui::EndMenuBar();
    }

    // ── Popup dialogs ─────────────────────────────────────────────

    // About
    if(g_showAbout){ ImGui::OpenPopup("About rat64pe"); g_showAbout=false; }
    if(ImGui::BeginPopupModal("About rat64pe",nullptr,ImGuiWindowFlags_AlwaysAutoResize)){
        ImGui::PushStyleColor(ImGuiCol_Text,{0.56f,0.52f,0.68f,1});
        ImGui::Text("rat64pe  -  PE File Analyzer");
        ImGui::PopStyleColor();
        ImGui::Separator();
        ImGui::Text("A lightweight PE analysis tool built with");
        ImGui::Text("Dear ImGui + DirectX 11.");
        ImGui::Spacing();
        ImGui::TextDisabled("Supports: .exe  .dll  .sys  .ocx");
        ImGui::TextDisabled("Arch:     PE32 (x86)  /  PE32+ (x64)");
        ImGui::Spacing(); ImGui::Separator();
        if(ImGui::Button("OK",{120,0})) ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }

    // Keyboard shortcuts
    if(g_showKeys){ ImGui::OpenPopup("Keyboard Shortcuts"); g_showKeys=false; }
    if(ImGui::BeginPopupModal("Keyboard Shortcuts",nullptr,ImGuiWindowFlags_AlwaysAutoResize)){
        ImGui::PushStyleColor(ImGuiCol_Text,{0.56f,0.52f,0.68f,1});
        ImGui::TextUnformatted("Global"); ImGui::PopStyleColor(); ImGui::Separator();
        ImGui::Text("  Ctrl+O              Open file");
        ImGui::Text("  Alt+F4              Exit");
        ImGui::Text("  Drag & Drop         Load PE file");
        ImGui::Spacing();
        ImGui::PushStyleColor(ImGuiCol_Text,{0.56f,0.52f,0.68f,1});
        ImGui::TextUnformatted("Disasm tab"); ImGui::PopStyleColor(); ImGui::Separator();
        ImGui::Text("  Right-click row     Context menu (copy, follow, jump)");
        ImGui::Text("  Jump to RVA         Navigate to address");
        ImGui::Text("  Search bar          Filter by mnemonic / bytes");
        ImGui::Spacing();
        ImGui::PushStyleColor(ImGuiCol_Text,{0.56f,0.52f,0.68f,1});
        ImGui::TextUnformatted("Imports tab"); ImGui::PopStyleColor(); ImGui::Separator();
        ImGui::Text("  Right-click         Copy name / jump to IAT");
        ImGui::Text("  Suspicious only     Filter dangerous APIs");
        ImGui::Spacing();
        ImGui::PushStyleColor(ImGuiCol_Text,{0.56f,0.52f,0.68f,1});
        ImGui::TextUnformatted("Hex Dump tab"); ImGui::PopStyleColor(); ImGui::Separator();
        ImGui::Text("  Patch Bytes         Edit bytes at offset");
        ImGui::Text("  Save Patched File   Write modified binary to disk");
        ImGui::Spacing();
        if(ImGui::Button("Close",{120,0})) ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }

    // Settings / Options
    if(g_showOptions){ ImGui::OpenPopup("Settings"); g_showOptions=false; }
    if(ImGui::BeginPopupModal("Settings",nullptr,ImGuiWindowFlags_AlwaysAutoResize)){
        ImGui::PushStyleColor(ImGuiCol_Text,{0.56f,0.52f,0.68f,1});
        ImGui::TextUnformatted("Analysis"); ImGui::PopStyleColor(); ImGui::Separator();
        ImGui::SetNextItemWidth(120);
        ImGui::InputInt("Min string length", &g_strMinLen, 1, 5);
        if(g_strMinLen<1) g_strMinLen=1; if(g_strMinLen>32) g_strMinLen=32;
        ImGui::SetNextItemWidth(120);
        ImGui::InputInt("Disasm instruction count", &g_disasmCount, 50, 100);
        if(g_disasmCount<50) g_disasmCount=50; if(g_disasmCount>2000) g_disasmCount=2000;
        ImGui::Spacing();
        ImGui::PushStyleColor(ImGuiCol_Text,{0.56f,0.52f,0.68f,1});
        ImGui::TextUnformatted("Interface"); ImGui::PopStyleColor(); ImGui::Separator();
        ImGui::Checkbox("Show status bar", &g_statusBar);
        ImGui::Spacing(); ImGui::Separator();
        if(ImGui::Button("Apply & Close",{140,0})){
            if(g_pe.valid){
                g_pe.strings=ExtractStrings(g_pe,(size_t)g_strMinLen);
                DWORD epRva=g_pe.is64bit?g_pe.opt64.AddressOfEntryPoint:g_pe.opt32.AddressOfEntryPoint;
                DWORD epOff=RvaToOffset(g_pe,epRva);
                g_disasm=Disassemble(g_pe,epOff,epRva,g_disasmCount);
            }
            ImGui::CloseCurrentPopup();
        }
        ImGui::SameLine();
        if(ImGui::Button("Cancel",{80,0})) ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }

    // Threat Summary
    if(g_showThreat){ ImGui::OpenPopup("Threat Summary"); g_showThreat=false; }
    if(ImGui::BeginPopupModal("Threat Summary",nullptr,ImGuiWindowFlags_AlwaysAutoResize)){
        if(g_pe.valid){
            int suspCount=0;
            std::vector<std::string> suspList;
            for(auto& dll:g_pe.imports) for(auto& fn:dll.funcs)
                if(IsSuspiciousImport(fn.name)){ suspCount++; suspList.push_back(dll.dll+"!"+fn.name); }
            int highEntropy=0;
            for(auto& sec:g_pe.sections) if(sec.entropy>7.0) highEntropy++;
            int risk=0;
            if(suspCount>0)  risk+=suspCount*2;
            if(highEntropy>0) risk+=highEntropy*3;
            if(g_pe.packer!="None detected") risk+=5;
            if(!g_pe.checksumOk) risk+=2;
            const char* riskLabel=risk==0?"CLEAN":risk<5?"LOW":risk<12?"MEDIUM":"HIGH";
            ImVec4 riskCol=risk==0?ImVec4{0.40f,0.62f,0.46f,1}:risk<5?ImVec4{0.56f,0.52f,0.68f,1}:risk<12?ImVec4{0.72f,0.63f,0.36f,1}:ImVec4{0.68f,0.36f,0.36f,1};
            ImGui::PushStyleColor(ImGuiCol_Text,{0.56f,0.52f,0.68f,1});
            size_t fsl=g_pe.filePath.rfind('\\');
            std::string fname2=(fsl!=std::string::npos)?g_pe.filePath.substr(fsl+1):g_pe.filePath;
            ImGui::Text("File: %s", fname2.c_str());
            ImGui::PopStyleColor(); ImGui::Separator();
            ImGui::Text("Risk Level:"); ImGui::SameLine();
            ImGui::PushStyleColor(ImGuiCol_Text,riskCol);
            ImGui::Text("%s  (%d pts)", riskLabel, risk);
            ImGui::PopStyleColor(); ImGui::Spacing();
            ImGui::PushStyleColor(ImGuiCol_Text,{0.56f,0.52f,0.68f,1});
            ImGui::TextUnformatted("Indicators"); ImGui::PopStyleColor(); ImGui::Separator();
            auto indicator=[&](bool bad, const char* msg){
                ImGui::PushStyleColor(ImGuiCol_Text,bad?ImVec4{0.68f,0.38f,0.38f,1}:ImVec4{0.40f,0.62f,0.46f,1});
                ImGui::Text("  %s  %s", bad?"[!]":"[+]", msg);
                ImGui::PopStyleColor();
            };
            indicator(g_pe.packer!="None detected",("Packer: "+g_pe.packer).c_str());
            indicator(!g_pe.checksumOk, g_pe.checksumOk?"Checksum OK":"Checksum MISMATCH");
            char sc[64]; snprintf(sc,sizeof(sc),"Suspicious imports: %d",suspCount); indicator(suspCount>0,sc);
            char hc[64]; snprintf(hc,sizeof(hc),"High-entropy sections: %d",highEntropy); indicator(highEntropy>0,hc);
            if(!suspList.empty()){
                ImGui::Spacing();
                ImGui::PushStyleColor(ImGuiCol_Text,{0.56f,0.52f,0.68f,1});
                ImGui::TextUnformatted("Suspicious APIs"); ImGui::PopStyleColor(); ImGui::Separator();
                int shown=0;
                for(auto& s:suspList){
                    if(shown++>=10){ImGui::TextDisabled("  ... and %d more",(int)suspList.size()-10);break;}
                    ImGui::PushStyleColor(ImGuiCol_Text,{0.70f,0.44f,0.33f,1});
                    ImGui::Text("  %s",s.c_str()); ImGui::PopStyleColor();
                }
            }
        }
        ImGui::Spacing(); ImGui::Separator();
        if(ImGui::Button("Close",{120,0})) ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }

    // Full Report Export
    if(g_showReport && g_pe.valid){
        g_showReport=false;
        std::string r;
        r+="rat64pe - Full Analysis Report\n";
        r+="================================\n\n";
        r+="File: "+g_pe.filePath+"\n";
        r+="Arch: "+(g_pe.is64bit?std::string("PE32+ (x64)"):std::string("PE32 (x86)"))+"\n";
        r+="Size: "+FmtDec(g_pe.data.size())+" bytes\n";
        r+="Packer: "+g_pe.packer+"\n";
        r+="Checksum: "+(g_pe.checksumOk?std::string("OK"):std::string("MISMATCH"))+"\n\n";
        r+="--- SECTIONS ---\n";
        for(auto& s:g_pe.sections){char b[128];snprintf(b,sizeof(b),"  %-8s  VA=%08X  SZ=%08X  Entropy=%.4f\n",s.name,s.vaddr,s.rawSize,s.entropy);r+=b;}
        r+="\n--- IMPORTS ---\n";
        for(auto& dll:g_pe.imports){
            r+="  ["+dll.dll+"]\n";
            for(auto& fn:dll.funcs){char b[256];snprintf(b,sizeof(b),"    %-50s%s\n",fn.name.c_str(),IsSuspiciousImport(fn.name)?" [SUSPICIOUS]":"");r+=b;}
        }
        r+="\n--- EXPORTS ---\n";
        for(auto& e:g_pe.exports){char b[128];snprintf(b,sizeof(b),"  %-50s  ord=%u  rva=%08X\n",e.name.c_str(),e.ordinal,e.rva);r+=b;}
        r+="\n--- STRINGS (first 100) ---\n";
        int sc2=0; for(auto& s:g_pe.strings){if(sc2++>=100)break;r+="  "+s+"\n";}
        std::string rpath=g_pe.filePath+"_report.txt";
        std::ofstream rf(rpath); if(rf){rf<<r;rf.close();}
        MessageBoxA(g_hWnd,("Report saved to:\n"+rpath).c_str(),"Export Report",MB_ICONINFORMATION);
    }


    // ── Tab bar ───────────────────────────────────────────────────
    static const char* tabs[]={"Headers","Sections","Imports","Exports","Relocations","Resources","TLS","Debug","Hex Dump","Disasm","Strings","Entropy"};
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing,{0,0});
    if(ImGui::BeginTabBar("##tabs",ImGuiTabBarFlags_NoCloseWithMiddleMouseButton)){
        for(int i=0;i<12;i++){
            // SetSelected for one frame when switching from menu
            ImGuiTabItemFlags f=(g_requestedTab==i)?ImGuiTabItemFlags_SetSelected:0;
            if(ImGui::BeginTabItem(tabs[i],nullptr,f)){
                g_activeTab=i;
                ImGui::EndTabItem();
            }
        }
        if(g_requestedTab>=0) g_requestedTab=-1; // consume after one frame
        ImGui::EndTabBar();
    }
    ImGui::PopStyleVar();

    // ── Content area ─────────────────────────────────────────────
    // Handle cross-ref tab jump requests
    if(g_xrefJumpTab>=0 && g_xrefJumpTab!=g_activeTab){
        g_activeTab=g_xrefJumpTab;
        g_xrefJumpTab=-1; // offset preserved, consumed by target tab
    }

    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding,{6,6});
    ImGui::BeginChild("##content",{0,0},false,ImGuiWindowFlags_None);
    ImGui::PopStyleVar();

    switch(g_activeTab){
    case  0: RenderHeaders();    break;
    case  1: RenderSections();   break;
    case  2: RenderImports();    break;
    case  3: RenderExports();    break;
    case  4: RenderRelocations();break;
    case  5: RenderResources();  break;
    case  6: RenderTLS();        break;
    case  7: RenderDebug();      break;
    case  8: RenderHexDump();    break;
    case  9: RenderDisasm();     break;
    case 10: RenderStrings();    break;
    case 11: RenderEntropy();    break;
    }
    ImGui::EndChild();
    ImGui::End();

    // Render
    const float cc[4]={0.071f,0.078f,0.098f,1};
    g_pd3dCtx->OMSetRenderTargets(1,&g_pRTV,nullptr);
    g_pd3dCtx->ClearRenderTargetView(g_pRTV,cc);
    ImGui::Render();
    ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
    g_pSwapChain->Present(1,0);
}

// ──────────────────────────────────────────────────────────────────────────────
//  WinMain
// ──────────────────────────────────────────────────────────────────────────────
int WINAPI WinMain(HINSTANCE hInstance,HINSTANCE,LPSTR lpCmd,int nShow){
    WNDCLASSEXW wc={sizeof(wc),CS_CLASSDC,WndProc,0,0,hInstance,
        (HICON)LoadImageW(hInstance,MAKEINTRESOURCEW(1),IMAGE_ICON,0,0,LR_DEFAULTSIZE|LR_SHARED),LoadCursorW(nullptr,IDC_ARROW),
        nullptr,nullptr,L"rat64pe",nullptr};
    RegisterClassExW(&wc);
    g_hWnd=CreateWindowExW(WS_EX_ACCEPTFILES,L"rat64pe",L"rat64pe (BETA)",
        WS_OVERLAPPEDWINDOW,CW_USEDEFAULT,CW_USEDEFAULT,1280,800,nullptr,nullptr,hInstance,nullptr);
    // Set both large and small icons from the embedded resource
    HICON hIconBig  =(HICON)LoadImageW(hInstance,MAKEINTRESOURCEW(1),IMAGE_ICON,
                        GetSystemMetrics(SM_CXICON),   GetSystemMetrics(SM_CYICON),   LR_DEFAULTCOLOR);
    HICON hIconSmall=(HICON)LoadImageW(hInstance,MAKEINTRESOURCEW(1),IMAGE_ICON,
                        GetSystemMetrics(SM_CXSMICON),GetSystemMetrics(SM_CYSMICON),LR_DEFAULTCOLOR);
    if(hIconBig)   SendMessageW(g_hWnd,WM_SETICON,ICON_BIG,  (LPARAM)hIconBig);
    if(hIconSmall) SendMessageW(g_hWnd,WM_SETICON,ICON_SMALL,(LPARAM)hIconSmall);
    DragAcceptFiles(g_hWnd,TRUE);

    if(!CreateD3D(g_hWnd)){CleanupD3D();UnregisterClassW(L"rat64pe",hInstance);return 1;}
    ShowWindow(g_hWnd,nShow);
    UpdateWindow(g_hWnd);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io=ImGui::GetIO();
    io.ConfigFlags|=ImGuiConfigFlags_NavEnableKeyboard;
    io.IniFilename=nullptr;  // no imgui.ini

    SetupStyle();

    ImGui_ImplWin32_Init(g_hWnd);
    ImGui_ImplDX11_Init(g_pd3dDevice,g_pd3dCtx);

    // Load fonts
    // Font 0: UI  (Segoe UI 14px)
    io.Fonts->AddFontFromFileTTF("C:\\Windows\\Fonts\\segoeui.ttf",14.0f);
    // Font 1: Mono (Consolas 13px) - used in hex dump
    if(io.Fonts->Fonts.Size==0) io.Fonts->AddFontDefault();
    io.Fonts->AddFontFromFileTTF("C:\\Windows\\Fonts\\consola.ttf",13.0f);
    if(io.Fonts->Fonts.Size<2) io.Fonts->AddFontDefault(); // fallback

    // Handle command-line arg (drag onto exe)
    if(lpCmd&&lpCmd[0]!='\0'){
        std::string p=lpCmd;
        if(!p.empty()&&p[0]=='"'){p=p.substr(1);auto q=p.rfind('"');if(q!=std::string::npos)p=p.substr(0,q);}
        if(!p.empty()) LoadFile(p);
    }

    MSG msg={};
    while(msg.message!=WM_QUIT){
        if(PeekMessageW(&msg,nullptr,0,0,PM_REMOVE)){
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
            if(msg.message==WM_QUIT) break;
            // Keyboard shortcut
            if(msg.message==WM_KEYDOWN&&msg.wParam=='O'&&(GetKeyState(VK_CONTROL)&0x8000)) OpenFileDlg();
        }
        RenderFrame();
    }

    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();
    CleanupD3D();
    DestroyWindow(g_hWnd);
    UnregisterClassW(L"rat64pe",hInstance);
    return 0;
}
