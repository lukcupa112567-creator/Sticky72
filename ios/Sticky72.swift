import SwiftUI
import Foundation
import Combine
import Security

struct Item: Codable, Identifiable {
    var uid: String
    var text: String
    var created: Int64
    var done: Int64?
    var due: Int64? = nil
    var id: String { uid }
}
struct Operation: Codable {
    var nonce = UUID().uuidString.lowercased()
    let kind: String
    let uid: String
    let text: String
    let created: Int64
    let done: Int64?
    let due: Int64?
    init(_ kind: String, _ item: Item) {
        self.kind = kind
        uid = item.uid
        text = item.text
        created = item.created
        done = item.done
        due = item.due
    }
}
struct Snapshot: Codable {
    var items: [Item] = []
    var pending: [Operation] = []
}
struct Session: Codable {
    struct User: Codable { let id: String }
    let access_token: String
    let refresh_token: String
    let expires_at: Int64
    let user: User
}
struct Login: Codable {
    let ref: String
    let key: String
    let email: String
    var session: Session
}
struct Problem: LocalizedError {
    let message: String
    var errorDescription: String? { message }
    init(_ value: String) { message = value }
}
enum Vault {
    static var query: [String:Any] {
        [kSecClass as String:kSecClassGenericPassword,
         kSecAttrService as String:"cz.sticky72.session",
         kSecAttrAccount as String:"current"]
    }
    static func read() -> Login? {
        var q = query
        q[kSecReturnData as String] = true
        var item: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary,&item) == errSecSuccess,
              let data = item as? Data else { return nil }
        return try? JSONDecoder().decode(Login.self,from:data)
    }
    static func write(_ value: Login?) throws {
        guard let value else {
            let code = SecItemDelete(query as CFDictionary)
            guard code == errSecSuccess || code == errSecItemNotFound else { throw Problem("Odhlášení selhalo.") }
            return
        }
        let fields: [String:Any] = [kSecValueData as String:try JSONEncoder().encode(value),
            kSecAttrAccessible as String:kSecAttrAccessibleWhenUnlockedThisDeviceOnly]
        var status = SecItemUpdate(query as CFDictionary,fields as CFDictionary)
        if status == errSecItemNotFound {
            status = SecItemAdd(query.merging(fields) { _, b in b } as CFDictionary,nil)
        }
        if status != errSecSuccess { throw Problem("Přihlášení nelze uložit do Klíčenky.") }
    }
}

@MainActor final class Store: ObservableObject {
    @Published var login: Login?
    @Published var state = Snapshot()
    @Published var busy = false
    @Published var status = "Přihlášení e-mailem"
    @Published var ref = ""
    @Published var key = ""
    @Published var email = ""
    @Published var code = ""
    private let decoder = JSONDecoder()
    init() {
        if let saved = Vault.read() {
            do { try activate(saved) } catch { status = error.localizedDescription }
        }
    }
    func cache(_ l: Login) -> URL {
        FileManager.default.urls(for:.documentDirectory,in:.userDomainMask)[0]
            .appendingPathComponent(l.ref+"-"+l.session.user.id+".json")
    }
    func activate(_ l: Login) throws {
        let path = cache(l)
        let local = FileManager.default.fileExists(atPath:path.path) ? try decoder.decode(Snapshot.self,from:Data(contentsOf:path)) : Snapshot()
        try Vault.write(l)
        state = local
        ref = l.ref; key = l.key; email = l.email
        login = l
        status = "Připojuji…"
    }
    func logout() {
        guard !busy else { return }
        do {
            try Vault.write(nil)
            state = Snapshot(); login = nil; code = ""; status = "Přihlas se znovu stejným e-mailem."
        } catch { status = error.localizedDescription }
    }
    func set(_ next: Snapshot) throws {
        guard let l = login else { throw Problem("Přihlas se.") }
        try JSONEncoder().encode(next).write(to:cache(l), options:[.atomic,.completeFileProtection])
        state = next
    }
    func now() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }
    func update(_ kind: String, _ item: Item, includeDeadline: Bool = false) -> Bool {
        var next = state
        if let i = next.items.firstIndex(where: { $0.id == item.id }) { next.items[i] = item }
        else { next.items.insert(item, at:0) }
        next.pending.append(Operation(kind,item))
        if includeDeadline { next.pending.append(Operation("deadline",item)) }
        do { try set(next) } catch { status = error.localizedDescription; return false }
        Task { await sync() }
        return true
    }
    func toggle(_ item: Item) {
        var value = item
        value.done = item.done == nil ? now() : nil
        _ = update("status",value)
    }
    func post(_ route: String, _ data: Data, token: String? = nil) async throws -> Data {
        guard ref.range(of:"^[a-z0-9]{15,32}$",options:.regularExpression) != nil,
              key.hasPrefix("sb_publishable_"),
              let url = URL(string:"https://"+ref+".supabase.co/"+route) else { throw Problem("Zkontroluj Project ID a veřejný klíč.") }
        var request = URLRequest(url:url,timeoutInterval:18)
        request.httpMethod = "POST"
        request.setValue(key,forHTTPHeaderField:"apikey")
        request.setValue("application/json",forHTTPHeaderField:"Content-Type")
        if let token { request.setValue("Bearer "+token,forHTTPHeaderField:"Authorization") }
        request.httpBody = data
        let (bytes,response) = try await URLSession.shared.data(for:request)
        let statusCode = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard (200...299).contains(statusCode) else { throw Problem("Chyba služby (\(statusCode)). Zkontroluj účet a připojení.") }
        return bytes
    }
    func auth(_ verify: Bool) async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        do {
            ref = ref.trimmingCharacters(in:.whitespacesAndNewlines).lowercased()
                .replacingOccurrences(of:"https://",with:"").replacingOccurrences(of:".supabase.co",with:"").replacingOccurrences(of:"/",with:"")
            key = key.trimmingCharacters(in:.whitespacesAndNewlines)
            email = email.trimmingCharacters(in:.whitespacesAndNewlines).lowercased()
            let encoder = JSONEncoder()
            if !verify {
                _ = try await post("auth/v1/otp",encoder.encode(["email":email]))
                status = "Zadej kód z e-mailu."
            } else {
                let bytes = try await post("auth/v1/verify",encoder.encode(["email":email,"token":code,"type":"email"]))
                try activate(Login(ref:ref,key:key,email:email,session:decoder.decode(Session.self,from:bytes)))
                code = ""
            }
        } catch { status = error.localizedDescription }
    }
    func sync() async {
        guard var l = login, !busy else { return }
        busy = true
        defer { busy = false }
        do {
            let encoder = JSONEncoder()
            if l.session.expires_at < now()/1000 + 90 {
                let response = try await post("auth/v1/token?grant_type=refresh_token",encoder.encode(["refresh_token":l.session.refresh_token]))
                let fresh = try decoder.decode(Session.self,from:response)
                guard fresh.user.id == l.session.user.id else { throw Problem("Změna účtu") }
                l.session = fresh
                try Vault.write(l); login = l
            }
            repeat {
                let batch = Array(state.pending.prefix(200))
                let response = try await post("rest/v1/rpc/sticky72_sync",encoder.encode(["ops":batch]),token:l.session.access_token)
                let items = try decoder.decode([Item].self,from:response)
                var next = state
                next.pending.removeFirst(batch.count)
                if next.pending.isEmpty { next.items = items }
                try set(next)
            } while !state.pending.isEmpty
            status = "Aktualizováno " + Date().formatted(date:.omitted,time:.shortened)
        } catch { status = "Čekám na synchronizaci · " + error.localizedDescription }
    }
}
@MainActor struct SignIn: View {
    @ObservedObject var store: Store
    var body: some View {
        Form {
            Section("Připojení ke Sticky 72") {
                TextField("Project ID",text:$store.ref)
                TextField("sb_publishable_…",text:$store.key)
                TextField("E-mail",text:$store.email).keyboardType(.emailAddress).textContentType(.emailAddress)
                Button("Poslat přihlašovací kód") { Task { await store.auth(false) } }
                TextField("Kód z e-mailu",text:$store.code).keyboardType(.numberPad).textContentType(.oneTimeCode)
                Button("Přihlásit se") { Task { await store.auth(true) } }
            }.disabled(store.busy)
            Text(store.status)
        }.textInputAutocapitalization(.never).autocorrectionDisabled().navigationTitle("Sticky 72")
    }
}
@MainActor struct Board: View {
    @ObservedObject var store: Store
    @State private var history = false
    @State private var draft = ""
    @State private var editing: Item?
    @State private var query = ""
    @State private var account = false
    @State private var datePicker = false
    @State private var due: Date?
    @State private var now = Date()
    private let ticker = Timer.publish(every:1, on:.main, in:.common).autoconnect()
    func late(_ item: Item) -> Bool {
        guard let due = item.due, item.done == nil else { return false }
        return due <= Int64(now.timeIntervalSince1970 * 1000)
    }
    func remaining(_ ms: Int64) -> String {
        let seconds = Double(ms) / 1000 - now.timeIntervalSince1970
        let n = Int(ceil(abs(seconds)))
        return (seconds <= 0 ? "Po termínu · " : "Zbývá · ") + String(format:"%02d:%02d:%02d",n/3600,(n/60)%60,n%60)
    }
    var visible: [Item] {
        store.state.items.filter { ($0.done != nil) == history && (query.isEmpty || $0.text.localizedCaseInsensitiveContains(query)) }
            .sorted { ($0.done ?? $0.created) > ($1.done ?? $1.created) }
    }
    func date(_ ms: Int64) -> String {
        Date(timeIntervalSince1970:Double(ms)/1000).formatted(date:.numeric,time:.shortened)
    }
    func submit() {
        let text = draft.trimmingCharacters(in:.whitespacesAndNewlines)
        guard !text.isEmpty || editing != nil else { return }
        var item = editing ?? Item(uid:UUID().uuidString.lowercased(),text:text,created:store.now(),done:nil)
        if let current = store.state.items.first(where: { $0.uid == item.uid }) { item.done = current.done }
        item.text = text
        item.due = due.map { Int64(($0.timeIntervalSince1970 * 1000).rounded()) }
        let changeDue = editing != nil && editing?.due != item.due
        if store.update(editing == nil ? "add":"edit",item, includeDeadline:changeDue) { draft = ""; editing = nil; due = nil }
    }
    var body: some View {
        VStack(spacing:12) {
            Picker("Přehled",selection:$history) {
                Text("Úkoly").tag(false); Text("Historie").tag(true)
            }.pickerStyle(.segmented).padding(.horizontal)
            if history { TextField("Hledat v historii",text:$query).textFieldStyle(.roundedBorder).padding(.horizontal) }
            List {
                if visible.isEmpty { Text(history ? "Zatím nic dokončeného":"Žádné úkoly").foregroundStyle(.secondary) }
                ForEach(visible) { item in
                    HStack(spacing:12) {
                        Button { store.toggle(item) } label: {
                            Image(systemName:history ? "arrow.uturn.backward.circle":"circle").font(.title2)
                        }.accessibilityLabel(history ? "Obnovit":"Dokončit")
                        VStack(alignment:.leading,spacing:4) {
                            Text(item.text.isEmpty ? "Obrázek uložený na PC":item.text)
                            Text("Vloženo "+date(item.created)).font(.caption).foregroundStyle(.secondary)
                            if let ms = item.due {
                                Text(item.done == nil ? remaining(ms) : "Termín "+date(ms))
                                    .font(.caption.bold()).monospacedDigit()
                            }
                            if let done = item.done { Text("Dokončeno "+date(done)).font(.caption.bold()) }
                        }
                        Spacer()
                        if !history {
                            Button { editing = item; draft = item.text; due = item.due.map { Date(timeIntervalSince1970:Double($0)/1000) } } label: { Image(systemName:"pencil") }.accessibilityLabel("Upravit")
                        }
                    }.buttonStyle(.borderless).padding(.vertical,4)
                    .foregroundStyle(late(item) ? Color.white : Color.primary)
                    .tint(late(item) ? Color.white : Color.teal)
                    .listRowBackground(late(item) ? Color(red:0.72,green:0.10,blue:0.21) : Color.clear)
                }
            }.listStyle(.plain).refreshable { await store.sync() }
            if !history {
                if let due {
                    Button("Termín · "+date(Int64(due.timeIntervalSince1970*1000))) { datePicker = true }
                }
                HStack {
                    Button { datePicker = true } label: { Image(systemName:"clock") }.accessibilityLabel("Termín poznámky")
                    if editing != nil { Button("Zrušit") { draft = ""; editing = nil; due = nil } }
                    TextField("Přidat úkol…",text:$draft).onSubmit(submit)
                    Button(action:submit) { Image(systemName:editing == nil ? "plus.circle.fill":"checkmark.circle.fill").font(.title) }
                }.padding(12).background(Color.teal.opacity(0.13),in:RoundedRectangle(cornerRadius:16)).padding(.horizontal)
            }
            Text(store.state.pending.isEmpty ? store.status : "Čeká na odeslání · \(store.state.pending.count)")
                .font(.caption).foregroundStyle(.secondary).padding(.bottom,5)
        }.onChange(of:history) { _ in query = "" }
        .onReceive(ticker) { now = $0 }
        .sheet(isPresented:$datePicker) {
            DeadlinePicker(initial:due) { due = $0 }
        }
        .navigationTitle(history ? "Historie":"Moje úkoly")
        .toolbar { Button { account = true } label: { Image(systemName:"person.crop.circle") } }
        .confirmationDialog(store.email,isPresented:$account,titleVisibility:.visible) {
            Button("Odhlásit se",role:.destructive) { store.logout() }.disabled(store.busy)
            Button("Zrušit",role:.cancel) {}
        }
    }
}
struct DeadlinePicker: View {
    @Environment(\.dismiss) private var dismiss
    @State private var value: Date
    let apply: (Date?) -> Void
    init(initial: Date?, apply: @escaping (Date?) -> Void) {
        _value = State(initialValue:initial ?? Date().addingTimeInterval(3600))
        self.apply = apply
    }
    var body: some View {
        NavigationStack {
            Form {
                DatePicker("Termín",selection:$value,displayedComponents:[.date,.hourAndMinute])
                Button("Nastavit") { apply(Date(timeIntervalSince1970:floor(value.timeIntervalSince1970/60)*60)); dismiss() }
                Button("Odebrat termín",role:.destructive) { apply(nil); dismiss() }
            }.navigationTitle("Termín poznámky")
            .toolbar { Button("Zrušit") { dismiss() } }
        }.presentationDetents([.medium,.large])
    }
}
@main @MainActor struct Sticky72App: App {
    @StateObject private var store = Store()
    @Environment(\.scenePhase) private var phase
    var body: some Scene {
        WindowGroup {
            NavigationStack {
                if store.login == nil { SignIn(store:store) }
                else { Board(store:store) }
            }.tint(.teal).environment(\.locale,Locale(identifier:"cs_CZ"))
            .task(id:phase == .active && store.login != nil) {
                while phase == .active && store.login != nil && !Task.isCancelled {
                    await store.sync()
                    do { try await Task.sleep(nanoseconds:7_000_000_000) } catch { break }
                }
            }
        }
    }
}
