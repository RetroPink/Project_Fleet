package com.checkovApi.Controllers;

import org.springframework.core.io.FileSystemResource;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.MultipartBodyBuilder;
import org.springframework.web.client.RestClient;

public class ApiClient {
    
    public static ResponseEntity<String> sendFile(String url, String filePath, String fileName, String hostName){
        RestClient client = RestClient.create();
        
        MultipartBodyBuilder builder = new MultipartBodyBuilder();
        builder.part("file", new FileSystemResource(filePath)).filename(fileName);
        
        return client.post()
            .uri(url)
            .header("Host", hostName)
            .contentType(MediaType.MULTIPART_FORM_DATA)
            .body(builder.build())
            .exchange((request, response) -> 
                ResponseEntity.status(response.getStatusCode())
                            .body(response.bodyTo(String.class))
            );
    }

    public static String sendText(String url, String text, String hostName, String fileName){
        RestClient client = RestClient.create();
    
        return client.post()
                .uri(url)
                .header("Host", hostName)
                .header("File", fileName)
                .contentType(MediaType.TEXT_PLAIN)
                .body(text)
                .retrieve()
                .body(String.class);
    }
}