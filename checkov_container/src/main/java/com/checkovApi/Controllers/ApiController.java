package com.checkovApi.Controllers;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.file.Path;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.scheduling.annotation.Async;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import com.checkovApi.ExecCheckov;

@RestController
@RequestMapping("/checkov/api")
public class ApiController {
    String dreadnoughtName = "localhost:8080";
    ExecCheckov execCheckov = new ExecCheckov();
    String hostName = System.getenv("HOSTNAME");

    @Async
    public CompletableFuture<Void> processScanAsync(String filePath, String originalFileName) {
        try {
            // Выполняем сканирование
            if (!originalFileName.contains("docker-compose")){
                String scanResult = execCheckov.scan(originalFileName);
            } else {
                String scanResult = execCheckov.scanCompose(originalFileName);
            }
            
            // Проверяем результат сканирования
            if (!scanResult.contains("Error ")) {
                // Отправляем файл с результатами сканирования
                ResponseEntity<String> response = ApiClient.sendFile(
                    "http://" + dreadnoughtName + "/api/checkov/ans_file",
                    scanResult,  // Здесь должен быть путь к файлу с результатами
                    originalFileName, hostName
                );
                
                if (response.getStatusCode().value() < 300) {
                    // Удаляем временный файл с образом
                    Files.deleteIfExists(Path.of(filePath));
                    
                    // Опционально: удаляем файл с результатами сканирования
                    Files.deleteIfExists(Path.of(scanResult));
                }
            } else {
                // Отправляем сообщение об ошибке
                ApiClient.sendText(
                    "http://" + dreadnoughtName + "/api/checkov/ans_error",
                    "Scan failed: " + scanResult, 
                    hostName,
                    originalFileName
                );
            }
        } catch (Exception e) {
            // Отправляем сообщение об ошибке при исключении
            try {
                ApiClient.sendText(
                    "http://" + dreadnoughtName + "/checkov/ans_error",
                    "Processing error: " + e.getMessage(), hostName,
                    originalFileName
                );
            } catch (Exception ex) {
                // Логируем ошибку отправки сообщения об ошибке
                System.err.println("Failed to send error notification: " + ex.getMessage());
            }
        }
        return CompletableFuture.completedFuture(null);
    }


    @GetMapping("/")
    @ResponseStatus(HttpStatus.OK)
    public void healthCheck() {}

    @PostMapping("/scan/artifact")
    public ResponseEntity<String> postScanConf(@RequestParam("file") MultipartFile file){
        try {
            String fileName = file.getOriginalFilename();
            String uniqueFileName = UUID.randomUUID() + "_" + fileName;
            Path tempFilePath = Paths.get("/tmp/" + uniqueFileName);
            
            // Сохраняем файл
            byte[] bytes = file.getBytes();
            Files.write(tempFilePath, bytes);
            
            // Запускаем асинхронную обработку
            processScanAsync(tempFilePath.toString(), fileName);
            
            // Немедленно отвечаем, что файл получен
            return ResponseEntity.ok("File received. Processing started.");
            
        } catch (IOException e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body("Error saving file: " + e.getMessage());
        }
    }

    @GetMapping("/info")
    public ResponseEntity<String> getTrivyVersion() {
        return ResponseEntity.ok(execCheckov.version());
    }

    @PostMapping("/load_db")
    public ResponseEntity<String> postLoadDB(@RequestParam("file") MultipartFile file){
        try {
            // Сохраняем или обрабатываем байты
            byte[] bytes = file.getBytes();
            Files.write(Paths.get("~/.cache/trivy" + file.getOriginalFilename()), bytes);
            return ResponseEntity.ok("OK");
        } catch (IOException e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        }
    }
}
