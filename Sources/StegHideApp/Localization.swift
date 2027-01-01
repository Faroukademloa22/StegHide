import Foundation

enum AppLanguage: String, CaseIterable, Identifiable {
    case en = "EN"
    case es = "ES"
    var id: String { rawValue }
}

struct L10n {
    let lang: AppLanguage

    // Tabs
    var tabHide: String { lang == .en ? "Hide File" : "Ocultar archivo" }
    var tabExtract: String { lang == .en ? "Extract File" : "Extraer archivo" }
    var tabAnalyze: String { lang == .en ? "Analyze" : "Analizar" }
    var helpButton: String { lang == .en ? "Help" : "Ayuda" }
    var subtitle: String {
        lang == .en
            ? "Offline Encryption & Static Steganography Inspector"
            : "Cifrado local e inspector estático de esteganografía"
    }

    // Hints
    var hideHint: String {
        lang == .en
            ? "Choose any photo format as the cover and any file to hide. Non-JPG covers are automatically converted into a JPG copy (keeping Windows compatibility) while leaving the original untouched."
            : "Elige cualquier formato de foto como portada y cualquier archivo para ocultar. Las portadas que no son JPG se convierten automáticamente a una copia JPG (compatible con Windows) sin modificar el original."
    }
    var extractHint: String {
        lang == .en
            ? "Select a JPG copy created by StegHide / Windows SteghideGUI and enter the original password."
            : "Elige la copia JPG creada por StegHide / SteghideGUI de Windows y escribe la contraseña original."
    }
    var analyzeHint: String {
        lang == .en
            ? "Read-only static inspection for Images, Text, PDF, Office/Macros, Stickers, Audio, and Video. Never executes scripts or macros."
            : "Análisis estático de solo lectura para imágenes, texto, PDF, Office/macros, stickers, audio y vídeo. Nunca ejecuta scripts ni macros."
    }

    // Labels
    var coverImageLabel: String { lang == .en ? "Cover photo" : "Foto de portada" }
    var sourceExtractLabel: String { lang == .en ? "File to extract from" : "Archivo para extraer" }
    var payloadLabel: String { lang == .en ? "File to hide" : "Archivo a ocultar" }
    var clearButton: String { lang == .en ? "Clear" : "Quitar" }
    var showPassword: String { lang == .en ? "Show password" : "Mostrar contraseña" }
    var hidePassword: String { lang == .en ? "Hide password" : "Ocultar contraseña" }
    var convertingCoverNote: String {
        lang == .en
            ? "Non-JPG image selected — a high-quality JPG copy will be created automatically so Windows SteghideGUI can also open it."
            : "Imagen no JPG seleccionada: se creará automáticamente una copia JPG de alta calidad compatible con Windows SteghideGUI."
    }
    var analyzeFileLabel: String { lang == .en ? "File to analyze" : "Archivo para analizar" }
    var openInExtract: String { lang == .en ? "Open in Extract" : "Abrir en Extraer" }
    var openInAnalyze: String { lang == .en ? "Inspect in Analyze" : "Inspeccionar en Analizar" }
    var chooseButton: String { lang == .en ? "Choose…" : "Elegir…" }
    var dropHint: String { lang == .en ? "Drag & drop a file here or click Choose…" : "Arrastra un archivo aquí o pulsa Elegir…" }
    var passwordLabel: String { lang == .en ? "Password" : "Contraseña" }
    var repeatPasswordLabel: String { lang == .en ? "Repeat password" : "Repetir contraseña" }
    var passwordNoteHide: String {
        lang == .en
            ? "Minimum 10 printable ASCII characters (no accents, \", or \\). There is no password recovery."
            : "Mínimo 10 caracteres ASCII imprimibles (sin acentos, ñ, \" ni \\). No hay recuperación de contraseña."
    }
    var passwordNoteExtract: String {
        lang == .en
            ? "Enter the exact password used when hiding the file, or leave blank if hidden without a password."
            : "Escribe la contraseña exacta usada al ocultar el archivo, o déjalo vacío si se ocultó sin contraseña."
    }
    var noPasswordToggle: String {
        lang == .en ? "Hide without a password" : "Ocultar sin contraseña"
    }
    var noPasswordWarning: String {
        lang == .en
            ? "No password mode keeps the SGUIJPG1 integrity wrapper (compatible with Windows SteghideGUI blank-password extract), but anyone with StegHide can recover the hidden file."
            : "El modo sin contraseña conserva la envoltura e integridad SGUIJPG1 (compatible con Windows SteghideGUI dejando la contraseña vacía), pero cualquiera con StegHide podrá recuperar el archivo."
    }
    var noPasswordToggleExtract: String {
        lang == .en ? "Hidden without a password" : "Ocultado sin contraseña"
    }
    var noPasswordWarningExtract: String {
        lang == .en
            ? "Extracting using an empty password (matches files hidden without a password on Mac or Windows)."
            : "Se extraerá con contraseña vacía (compatible con archivos ocultados sin contraseña en Mac o Windows)."
    }

    // Primary buttons
    var runHide: String { lang == .en ? "Hide & Save Copy…" : "Ocultar y guardar copia…" }
    var runExtract: String { lang == .en ? "Extract & Save…" : "Extraer y guardar…" }
    var runAnalyze: String { lang == .en ? "Run Static Scan" : "Iniciar análisis estático" }
    var exportReport: String { lang == .en ? "Export Report…" : "Exportar informe…" }
    var copyHash: String { lang == .en ? "Copy" : "Copiar" }
    var copied: String { lang == .en ? "Copied!" : "¡Copiado!" }

    // Signature hints
    func sigDetected(size: String) -> String {
        lang == .en
            ? "\(size) · Encrypted attachment signature (SGUIJPG1) detected. Enter the password to extract."
            : "\(size) · Firma de adjunto cifrado (SGUIJPG1) detectada. Escribe la contraseña original."
    }
    func sigMissing(size: String) -> String {
        lang == .en
            ? "\(size) · No SGUIJPG1 signature detected. Try the Analyze tab to inspect for other anomalies."
            : "\(size) · Sin firma SGUIJPG1. Prueba la pestaña Analizar para buscar otras anomalías."
    }

    // Status messages
    var processing: String { lang == .en ? "Processing…" : "Procesando…" }
    var encrypting: String { lang == .en ? "Encrypting file and building JPG copy…" : "Cifrando el archivo y creando la copia JPG…" }
    var decrypting: String { lang == .en ? "Verifying integrity and decrypting…" : "Verificando integridad y descifrando…" }
    var scanning: String { lang == .en ? "Analyzing file structure and statistics…" : "Analizando la estructura y estadísticas del archivo…" }
    var cancelled: String { lang == .en ? "Operation cancelled. Nothing was saved." : "Operación cancelada. No se guardó el resultado." }
    var selectFilesErr: String { lang == .en ? "Please select the required file(s) first." : "Selecciona los archivos necesarios para continuar." }
    var sameFileErr: String { lang == .en ? "Choose a secret file different from the cover image." : "Elige un archivo distinto de la portada." }
    var passwordMismatchErr: String { lang == .en ? "Passwords do not match." : "Las contraseñas no coinciden." }
    var passwordEmptyErr: String { lang == .en ? "Please enter a password." : "Escribe una contraseña." }
    var passwordRequiredForExtractErr: String {
        lang == .en
            ? "Incorrect password, missing password, or the file has been modified."
            : "Contraseña incorrecta, requerida o el archivo ha sido modificado."
    }
    var jpgOnlyErr: String { lang == .en ? "The selected cover could not be read as a supported image format." : "No se pudo leer la portada como un formato de imagen compatible." }
    var noSignatureErr: String { lang == .en ? "No SGUIJPG1 encrypted attachment signature was found in this file." : "No se encontró la firma de adjunto cifrado SGUIJPG1 en este archivo." }
    var overwriteAlert: String {
        lang == .en
            ? "Choose a new filename. Existing files are never overwritten."
            : "Elige un nombre nuevo. Los archivos existentes se conservan."
    }
    var cannotCloseBusy: String {
        lang == .en
            ? "Please wait for the current operation to finish."
            : "Espera a que termine el proceso actual."
    }

    // Report
    var reportSummary: String { lang == .en ? "Scan Summary" : "Resumen del análisis" }
    var findingsTitle: String { lang == .en ? "Findings" : "Hallazgos" }
    var noAnomalies: String { lang == .en ? "No structural or statistical anomalies detected." : "No se detectaron anomalías estructurales ni estadísticas." }
    var notesTitle: String { lang == .en ? "Notes & Limitations" : "Notas y limitaciones" }

    // Help
    var helpTitle: String { lang == .en ? "About StegHide for macOS" : "Ayuda de StegHide para macOS" }
    var helpBody: String {
        if lang == .en {
            return """
            1. Hide File (SGUIJPG1 Encrypted Attachment)
            Select a JPG photo and any secret file, then enter a password of at least 10 printable ASCII characters (no accents, double quotes, or backslashes). StegHide encrypts both the file and its original filename using AES-256-CBC + HMAC-SHA256 (PBKDF2-SHA256, 600,000 iterations) and appends it to a new copy of the JPG. Your original photo is never changed.

            Important: This format is detectable by inspecting file size or trailing bytes. Always send the copy as a document/file (AirDrop, email attachment, Drive), not as a compressed chat photo, or messaging apps may strip the hidden payload.

            2. Extract File
            Select a JPG copy created on macOS or Windows (SteghideGUI 1.4), enter the original password, and save the recovered file with its original name.

            3. Analyze (Static Inspector)
            Performs read-only structural and statistical checks on JPEG, PNG/APNG, GIF, PDF, Microsoft Office/Macros (.docx/.xlsx/.pptx/.docm/.doc/.xls), Stickers (.webp/.tgs), Audio (.wav/.au/.flac/.aiff/.mp3/.m4a), Video (.mp4/.mov/.avi/.mkv/.webm), and Text files. It never executes scripts, macros, or payloads.

            4. Privacy & Offline Design
            100% offline. Zero third-party libraries, zero network calls, zero accounts. Passwords stay in memory only and temporary files are deleted immediately after each operation.
            """
        } else {
            return """
            1. Ocultar archivo (Adjunto cifrado SGUIJPG1)
            Elige una foto JPG y cualquier archivo secreto, y escribe dos veces una contraseña de al menos 10 caracteres ASCII imprimibles (sin acentos, ñ, comillas dobles ni barra inversa). StegHide cifra el archivo y su nombre original con AES-256-CBC + HMAC-SHA256 (PBKDF2-SHA256, 600 000 iteraciones) y lo añade al final de una copia nueva del JPG. La foto original no se modifica.

            Importante: Este formato es detectable inspeccionando el tamaño o los bytes finales. Envía la copia siempre como archivo/documento para evitar que una app recomprima la foto y elimine el adjunto.

            2. Extraer archivo
            Elige una copia JPG creada en macOS o Windows (SteghideGUI 1.4), escribe la contraseña original y guarda el archivo recuperado con su nombre original.

            3. Analizar (Inspector estático)
            Realiza comprobaciones estructurales y estadísticas de solo lectura en JPG, PNG/APNG, GIF, PDF, Microsoft Office/macros (.docx/.xlsx/.pptx/.docm/.doc/.xls), stickers (.webp/.tgs), audio (.wav/.au/.flac/.aiff/.mp3/.m4a), vídeo (.mp4/.mov/.avi/.mkv/.webm) y texto. Nunca ejecuta scripts, macros ni cargas útiles.

            4. Privacidad y uso local
            100% sin conexión. Sin librerías de terceros, sin red, sin cuentas. Las contraseñas permanecen solo en memoria y los archivos temporales se eliminan al terminar.
            """
        }
    }
    var closeButton: String { lang == .en ? "Close" : "Cerrar" }
}
